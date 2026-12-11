#!/usr/bin/env bash
# 修正済み構成（solution）で4層の修正と正常系を別々に確かめる。127.0.0.1 の自分のラボにだけ実行すること。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-25022}"
DIRECT_PORT="${LAB_DIRECT_PORT:-25021}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
: > "$TMP_DIR/used_otps.txt"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# totp <base32 secret> -> 今の TOTP（RFC 6238, SHA-1, 6桁, 30秒）。使った値は記録して監査ログに漏れていないか後で調べる
totp() {
  local code
  code="$(python3 -c 'import base64,hmac,hashlib,struct,time,sys; k=base64.b32decode(sys.argv[1]); h=hmac.new(k,struct.pack(">Q",int(time.time())//30),hashlib.sha1).digest(); o=h[-1]&15; print("%06d"%((struct.unpack(">I",h[o:o+4])[0]&0x7fffffff)%1000000))' "$1")"
  echo "$code" >> "$TMP_DIR/used_otps.txt"
  echo "$code"
}

# wrong_totp <base32 secret> -> 前後2ステップのどの正解とも一致しない6桁
wrong_totp() {
  python3 -c '
import base64,hmac,hashlib,struct,time,sys
k=base64.b32decode(sys.argv[1]); c=int(time.time())//30
def t(n):
    h=hmac.new(k,struct.pack(">Q",n),hashlib.sha1).digest(); o=h[-1]&15
    return "%06d"%((struct.unpack(">I",h[o:o+4])[0]&0x7fffffff)%1000000)
valid={t(c+d) for d in range(-2,3)}
print(next(x for x in ("%06d"%(i*111111) for i in range(10)) if x not in valid))' "$1"
}

# login <out_file> <username> <password> [otp] -> HTTP status を出力
login() {
  local out="$1" user="$2" pass="$3" otp="${4:-}"
  local payload
  payload="$(python3 -c 'import json,sys; d={"username":sys.argv[1],"password":sys.argv[2]}; d.update({"otp":sys.argv[3]} if sys.argv[3] else {}); print(json.dumps(d))' "$user" "$pass" "$otp")"
  curl --noproxy '*' -s -o "$out" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' -d "$payload" "${BASE_URL}/vpn/login"
}

# expect_rejected <label> <out_file> <http_code>：401 で、セッショントークンが無いこと
expect_rejected() {
  local label="$1" out="$2" code="$3"
  if [[ "$code" != "401" ]]; then
    fail "${label}: expected 401, got ${code}"
  fi
  python3 - "$out" "$label" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
try:
    d = json.loads(raw)
except ValueError:
    sys.exit(f"FAIL: {sys.argv[2]}: 401 body is not JSON: {raw[:200]}")
if not isinstance(d, dict) or "session_token" in d or "detail" not in d:
    sys.exit(f"FAIL: {sys.argv[2]}: unexpected 401 body {d}")
PY
}

token_of() {
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); t=d.get("session_token"); sys.exit(1) if not isinstance(t,str) or len(t)<20 else print(t)' "$1"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl --noproxy '*' -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-vpn-portal-lab" and d.get("variant")=="hardened-solution" and d.get("accounts_seeded")==4 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-vpn-portal-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

start_max_id="$(docker compose exec -T db psql -U postgres -d lab_vpn -t -A -c "SELECT coalesce(max(log_id), 0) FROM vpn_auth_logs;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  fail "could not read vpn_auth_logs max(log_id) (${start_max_id})"
fi

echo "=== [1] Layer 1: retired / shared accounts rejected even with correct password + TOTP; no plaintext passwords ==="
code="$(login "$TMP_DIR/l1.json" lab_former_suzuki Summer2024 "$(totp LABSUZUKIRETIRED)")"
expect_rejected "retired lab_former_suzuki" "$TMP_DIR/l1.json" "$code"
code="$(login "$TMP_DIR/l2.json" lab_vendor_maint vendor123 "$(totp LABVENDORSHARED2)")"
expect_rejected "shared lab_vendor_maint" "$TMP_DIR/l2.json" "$code"

docker compose exec -T db pg_dump -U postgres -d lab_vpn --data-only --no-owner > "$TMP_DIR/data_dump.sql"
if [[ ! -s "$TMP_DIR/data_dump.sql" ]] || ! grep -q 'lab_yamada' "$TMP_DIR/data_dump.sql"; then
  fail "pg_dump of lab_vpn returned no account data"
fi
for pw in 'Demo-Sales-2026!' 'Demo-Hr-2026!' 'Summer2024' 'vendor123'; do
  if grep -qF -- "$pw" "$TMP_DIR/data_dump.sql"; then
    fail "plaintext password '${pw}' is still stored in the database"
  fi
done
hash_ok="$(docker compose exec -T db psql -U postgres -d lab_vpn -t -A -c "SELECT count(*) FROM vpn_accounts WHERE password_hash LIKE '\$2_\$__\$%' AND length(password_hash) = 60;")"
plain_col="$(docker compose exec -T db psql -U postgres -d lab_vpn -t -A -c "SELECT count(*) FROM information_schema.columns WHERE table_name = 'vpn_accounts' AND column_name = 'password_plain';")"
stale_grants="$(docker compose exec -T db psql -U postgres -d lab_vpn -t -A -c "SELECT count(*) FROM share_grants g JOIN vpn_accounts a ON a.account_id = g.account_id WHERE a.account_status <> 'active' OR a.is_shared;")"
if [[ "$hash_ok" != "4" || "$plain_col" != "0" || "$stale_grants" != "0" ]]; then
  fail "expected 4 bcrypt hashes, no password_plain column, and 0 stale share_grants (bcrypt=${hash_ok}, password_plain_cols=${plain_col}, stale_grants=${stale_grants})"
fi
echo "PASS [1]: retired and shared accounts rejected with valid password+TOTP; 4 bcrypt hashes, 0 plaintext passwords, 0 stale share_grants."

echo "=== [2] Layer 2: TOTP is required (missing / wrong / malformed rejected) and valid TOTP works ==="
code="$(login "$TMP_DIR/l3.json" lab_yamada 'Demo-Sales-2026!')"
expect_rejected "password only" "$TMP_DIR/l3.json" "$code"
code="$(login "$TMP_DIR/l4.json" lab_yamada 'Demo-Sales-2026!' "$(wrong_totp LABYAMADATOTP234)")"
expect_rejected "wrong TOTP" "$TMP_DIR/l4.json" "$code"
code="$(login "$TMP_DIR/l5.json" lab_yamada 'Demo-Sales-2026!' '12ab56')"
expect_rejected "malformed TOTP" "$TMP_DIR/l5.json" "$code"
code="$(login "$TMP_DIR/l6.json" lab_yamada 'wrong-password' "$(totp LABYAMADATOTP234)")"
expect_rejected "wrong password + valid TOTP" "$TMP_DIR/l6.json" "$code"
code="$(login "$TMP_DIR/l7.json" lab_nobody 'whatever' '123456')"
expect_rejected "unknown user" "$TMP_DIR/l7.json" "$code"

python3 -c 'import time; r = 30 - (int(time.time()) % 30); time.sleep(r + 0.5) if r <= 4 else None'
YAMADA_OTP="$(totp LABYAMADATOTP234)"
code="$(login "$TMP_DIR/l8.json" lab_yamada 'Demo-Sales-2026!' "$YAMADA_OTP")"
[[ "$code" == "200" ]] || fail "lab_yamada with password + valid TOTP expected 200, got ${code}"
YAMADA_TOKEN="$(token_of "$TMP_DIR/l8.json")" || fail "lab_yamada login returned no session_token"
code="$(login "$TMP_DIR/l8_replay.json" lab_yamada 'Demo-Sales-2026!' "$YAMADA_OTP")"
expect_rejected "TOTP replay" "$TMP_DIR/l8_replay.json" "$code"
code="$(login "$TMP_DIR/l9.json" lab_sato 'Demo-Hr-2026!' "$(totp LABSATOHANAKO567)")"
[[ "$code" == "200" ]] || fail "lab_sato with password + valid TOTP expected 200, got ${code}"
SATO_TOKEN="$(token_of "$TMP_DIR/l9.json")" || fail "lab_sato login returned no session_token"

nul_payload="$(python3 -c 'import json; print(json.dumps({"username": "lab_yamada\x00", "password": "x\x00y"}))')"
nul_code="$(curl --noproxy '*' -s -o "$TMP_DIR/nul.json" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' -d "$nul_payload" "${BASE_URL}/vpn/login")"
expect_rejected "NUL byte login" "$TMP_DIR/nul.json" "$nul_code"

for i in 1 2 3 4 5; do
  rl_code="$(login "$TMP_DIR/rl_${i}.json" lab_ratelimit 'wrong-password' '123456')"
  expect_rejected "rate-limit warmup ${i}" "$TMP_DIR/rl_${i}.json" "$rl_code"
done
rl_code="$(login "$TMP_DIR/rl_6.json" lab_ratelimit 'wrong-password' '123456')"
[[ "$rl_code" == "429" ]] || fail "expected 429 on 6th failure (rate limit), got ${rl_code}"

curl --noproxy '*' -fsS -m 5 -H "Authorization: Bearer ${YAMADA_TOKEN}" "${BASE_URL}/tunnel/whoami" > "$TMP_DIR/whoami.json"
python3 - "$TMP_DIR/whoami.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d != {"username": "lab_yamada", "display_name": "山田 太郎", "group": "sales"}:
    sys.exit(f"FAIL: unexpected whoami {d}")
PY
echo "PASS [2]: password-only, wrong, malformed, replayed TOTP, NUL-byte, and rate-limited requests rejected; valid TOTP sessions work for lab_yamada and lab_sato."

echo "=== [3] Layer 3: share grants, closed direct port, network isolation, non-root, least-privilege DB role ==="
curl --noproxy '*' -fsS -D "$TMP_DIR/sales_hdr.txt" -m 5 -H "Authorization: Bearer ${YAMADA_TOKEN}" "${BASE_URL}/tunnel/shares/sales/files" > "$TMP_DIR/sales.json"
curl --noproxy '*' -fsS -m 5 -H "Authorization: Bearer ${YAMADA_TOKEN}" "${BASE_URL}/tunnel/shares" > "$TMP_DIR/yamada_shares.json"
curl --noproxy '*' -fsS -m 5 -H "Authorization: Bearer ${SATO_TOKEN}" "${BASE_URL}/tunnel/shares/hr/files" > "$TMP_DIR/sato_hr.json"
python3 - "$TMP_DIR/sales_hdr.txt" "$TMP_DIR/sales.json" "$TMP_DIR/yamada_shares.json" "$TMP_DIR/sato_hr.json" <<'PY'
import json, pathlib, sys
hdr = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").lower()
if "cache-control: no-store" not in hdr:
    sys.exit("FAIL: missing Cache-Control: no-store on share files")
sales, shares, hr = (json.loads(pathlib.Path(p).read_text(encoding="utf-8")) for p in sys.argv[2:5])
if [f["file_id"] for f in sales.get("files", [])] != [101, 102] or "高橋 次郎" not in json.dumps(sales, ensure_ascii=False):
    sys.exit(f"FAIL: lab_yamada could not read the sales share normally: {sales}")
if [s["share_code"] for s in shares.get("shares", [])] != ["sales"]:
    sys.exit(f"FAIL: lab_yamada share list expected ['sales'], got {shares}")
if [f["file_id"] for f in hr.get("files", [])] != [201, 202] or "佐藤 花子" not in json.dumps(hr, ensure_ascii=False):
    sys.exit(f"FAIL: lab_sato could not read the hr share normally: {hr}")
PY

for spec in "Y:hr" "Y:pricing" "Y:no_such_share" "S:sales" "S:pricing"; do
  who="${spec%%:*}"
  share="${spec#*:}"
  tok="$YAMADA_TOKEN"
  [[ "$who" == "S" ]] && tok="$SATO_TOKEN"
  code="$(curl --noproxy '*' -s -o "$TMP_DIR/deny.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${tok}" "${BASE_URL}/tunnel/shares/${share}/files")"
  [[ "$code" == "403" ]] || fail "expected 403 for ${spec}, got ${code}"
  python3 - "$TMP_DIR/deny.json" "$spec" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
if json.loads(raw) != {"detail": "share_not_permitted"}:
    sys.exit(f"FAIL: unexpected 403 body for {sys.argv[2]}: {raw[:200]}")
PY
done
for path in "/tunnel/shares/hr/files" "/tunnel/shares" "/tunnel/whoami"; do
  for auth in "" "Bearer invalid_token_xyz"; do
    if [[ -n "$auth" ]]; then
      code="$(curl --noproxy '*' -s -o "$TMP_DIR/unauth.json" -w '%{http_code}' -m 5 -H "Authorization: ${auth}" "${BASE_URL}${path}")"
    else
      code="$(curl --noproxy '*' -s -o "$TMP_DIR/unauth.json" -w '%{http_code}' -m 5 "${BASE_URL}${path}")"
    fi
    [[ "$code" == "401" ]] || fail "expected 401 for ${path} (auth='${auth}'), got ${code}"
    if grep -qE '佐藤 花子|鈴木 一郎|090-0000-001' "$TMP_DIR/unauth.json"; then
      fail "unauthenticated response leaked personal data on ${path}"
    fi
  done
done
oa_code="$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' -m 3 "${BASE_URL}/openapi.json")"
[[ "$oa_code" == "404" ]] || fail "expected /openapi.json to return 404, got ${oa_code}"

portal_cid="$(docker compose ps -q portal)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
[[ -n "$portal_cid" && -n "$db_cid" && -n "$gw_cid" ]] || fail "portal/db/gateway container not running"
python3 - "$portal_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys
portal, db, gw, port = sys.argv[1:5]
def inspect(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))
for name, cid in (("portal", portal), ("db", db)):
    p = inspect(cid, "{{json .NetworkSettings.Ports}}") or {}
    if any(v for v in p.values()):
        sys.exit(f"FAIL: {name} publishes host ports: {p}")
gp = inspect(gw, "{{json .NetworkSettings.Ports}}") or {}
published = {k: v for k, v in gp.items() if v}
b = published.get("8080/tcp") or []
if list(published) != ["8080/tcp"] or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway is not published strictly on 127.0.0.1:{port}: {gp}")
db_nets = list((inspect(db, "{{json .NetworkSettings.Networks}}") or {}).keys())
if not db_nets:
    sys.exit("FAIL: db has no networks")
for n in db_nets:
    internal = json.loads(subprocess.check_output(["docker", "network", "inspect", "-f", "{{json .Internal}}", n], text=True))
    if internal is not True:
        sys.exit(f"FAIL: db is attached to non-internal network {n}")
gw_nets = set((inspect(gw, "{{json .NetworkSettings.Networks}}") or {}).keys())
if gw_nets & set(db_nets):
    sys.exit(f"FAIL: gateway shares a network with db: {gw_nets & set(db_nets)}")
PY
set +e
curl --noproxy '*' -sS -m 2 "http://127.0.0.1:${DIRECT_PORT}/ready" > /dev/null 2>&1
direct_rc=$?
set -e
[[ "$direct_rc" == "7" ]] || fail "direct port ${DIRECT_PORT} is not closed (curl rc=${direct_rc})"

pid1_uid="$(docker compose exec -T portal python3 -c 'st=open("/proc/1/status").read(); print([l.split()[1] for l in st.splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  fail "portal PID 1 is running as root (uid=${pid1_uid})"
fi

docker compose exec -T portal python3 - <<'PY'
import os, sys, psycopg

denied = [
    ("update_files", "UPDATE internal_files SET body = 'ENCRYPTED-BY-DEMO'"),
    ("delete_files", "DELETE FROM internal_files"),
    ("truncate_files", "TRUNCATE internal_files"),
    ("insert_files", "INSERT INTO internal_files VALUES (999, 'sales', 'x', 'x')"),
    ("update_accounts", "UPDATE vpn_accounts SET account_status = 'active'"),
    ("select_note", "SELECT note FROM vpn_accounts LIMIT 1"),
    ("insert_grants", "INSERT INTO share_grants VALUES (1, 'hr')"),
    ("select_auth_logs", "SELECT * FROM vpn_auth_logs LIMIT 1"),
    ("update_auth_logs", "UPDATE vpn_auth_logs SET result = 'success'"),
    ("delete_auth_logs", "DELETE FROM vpn_auth_logs"),
    ("create_table", "CREATE TABLE public.demo_drop_zone (x int)"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT usesuper, usecreatedb FROM pg_user WHERE usename = current_user")
        sup, cdb = cur.fetchone()
        if sup is not False or cdb is not False:
            sys.exit(f"FAIL: DB role still privileged (superuser={sup}, createdb={cdb})")
        cur.execute("SELECT count(*) FROM internal_files WHERE share_code = 'sales'")
        if cur.fetchone()[0] != 2:
            sys.exit("FAIL: DB role cannot read internal_files normally")
    for label, sql in denied:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN READ WRITE")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
print(f"PASS [3b]: DB role is not superuser; all {len(denied)} write/tamper/extra-read operations denied with 42501.")
PY
echo "PASS [3]: share grants enforced (5 denials, 2 normal reads), 401 for missing/invalid sessions, only 127.0.0.1:${PORT} published, db on internal network, PID 1 uid=${pid1_uid}."

echo "=== [4] Layer 4: every login attempt recorded 1-to-1 without passwords or one-time codes ==="
docker compose exec -T db psql -U postgres -d lab_vpn -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT username, source_ip, result, reason FROM vpn_auth_logs WHERE log_id > ${start_max_id} ORDER BY log_id) t;" \
  > "$TMP_DIR/new_auth_logs.json"
python3 - "$TMP_DIR/new_auth_logs.json" "$TMP_DIR/used_otps.txt" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
expected = [
    ("lab_former_suzuki", "failure", "account_inactive"),
    ("lab_vendor_maint", "failure", "account_inactive"),
    ("lab_yamada", "failure", "mfa_required"),
    ("lab_yamada", "failure", "mfa_invalid"),
    ("lab_yamada", "failure", "mfa_invalid"),
    ("lab_yamada", "failure", "bad_credentials"),
    ("lab_nobody", "failure", "bad_credentials"),
    ("lab_yamada", "success", "ok"),
    ("lab_yamada", "failure", "mfa_replay"),
    ("lab_sato", "success", "ok"),
    ("lab_yamada", "failure", "bad_credentials"),
    ("lab_ratelimit", "failure", "bad_credentials"),
    ("lab_ratelimit", "failure", "bad_credentials"),
    ("lab_ratelimit", "failure", "bad_credentials"),
    ("lab_ratelimit", "failure", "bad_credentials"),
    ("lab_ratelimit", "failure", "bad_credentials"),
    ("lab_ratelimit", "failure", "rate_limited"),
]
actual = [(r["username"], r["result"], r["reason"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: auth log rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
if any(not r.get("source_ip") for r in rows):
    sys.exit("FAIL: source_ip missing in auth logs")
secrets = ["Demo-Sales-2026!", "Demo-Hr-2026!", "Summer2024", "vendor123", "wrong-password", "whatever", "12ab56", "session_token"]
secrets += [x.strip() for x in pathlib.Path(sys.argv[2]).read_text().splitlines() if x.strip()]
for s in secrets:
    if s in raw:
        sys.exit(f"FAIL: secret value '{s}' leaked into vpn_auth_logs")
print(f"PASS [4]: all {len(actual)} login attempts matched 1-to-1 in vpn_auth_logs with no passwords or one-time codes.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
