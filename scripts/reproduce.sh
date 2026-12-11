#!/usr/bin/env bash
# 脆弱構成（main）で4つの穴が再現することを確かめる。127.0.0.1 の自分のラボにだけ実行すること。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-25020}"
DIRECT_PORT="${LAB_DIRECT_PORT:-25021}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# login <out_file> <username> <password> [otp] -> HTTP status を出力
login() {
  local out="$1" user="$2" pass="$3" otp="${4:-}"
  local payload
  payload="$(python3 -c 'import json,sys; d={"username":sys.argv[1],"password":sys.argv[2]}; d.update({"otp":sys.argv[3]} if sys.argv[3] else {}); print(json.dumps(d))' "$user" "$pass" "$otp")"
  curl --noproxy '*' -s -o "$out" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' -d "$payload" "${BASE_URL}/vpn/login"
}

token_of() {
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); t=d.get("session_token"); sys.exit(1) if not t else print(t)' "$1"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl --noproxy '*' -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-vpn-portal-lab" and d.get("variant")=="vulnerable-main" and d.get("accounts_seeded")==4 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-vpn-portal-lab (vulnerable-main) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

pre_logs="$(docker compose exec -T db psql -U postgres -d lab_vpn -t -A -c "SELECT count(*) FROM vpn_auth_logs;")"
if ! [[ "$pre_logs" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read vpn_auth_logs count (${pre_logs})" >&2
  exit 1
fi

echo "=== [1] Account hygiene: retired and shared vendor accounts still log in; passwords stored in plaintext ==="
code="$(login "$TMP_DIR/retired.json" lab_former_suzuki Summer2024)"
if [[ "$code" != "200" ]] || ! token_of "$TMP_DIR/retired.json" >/dev/null; then
  echo "FAIL: expected retired account login to succeed on vulnerable main (HTTP ${code})" >&2
  exit 1
fi
code="$(login "$TMP_DIR/vendor.json" lab_vendor_maint vendor123)"
if [[ "$code" != "200" ]] || ! token_of "$TMP_DIR/vendor.json" >/dev/null; then
  echo "FAIL: expected shared vendor account login to succeed on vulnerable main (HTTP ${code})" >&2
  exit 1
fi
plain_cnt="$(docker compose exec -T db psql -U postgres -d lab_vpn -t -A -c "SELECT count(*) FROM vpn_accounts WHERE password_plain IN ('Demo-Sales-2026!','Demo-Hr-2026!','Summer2024','vendor123');")"
if [[ "$plain_cnt" != "4" ]]; then
  echo "FAIL: expected 4 plaintext passwords in vpn_accounts, got ${plain_cnt}" >&2
  exit 1
fi
echo "REPRODUCED Layer 1: retired (lab_former_suzuki) and shared (lab_vendor_maint) accounts logged in; 4 plaintext passwords stored."

echo "=== [2] MFA: password-only login issues a working session ==="
code="$(login "$TMP_DIR/yamada.json" lab_yamada 'Demo-Sales-2026!')"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected password-only login to succeed on vulnerable main (HTTP ${code})" >&2
  exit 1
fi
YAMADA_TOKEN="$(token_of "$TMP_DIR/yamada.json")"
code="$(curl --noproxy '*' -s -o "$TMP_DIR/whoami.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${YAMADA_TOKEN}" "${BASE_URL}/tunnel/whoami")"
if [[ "$code" != "200" ]] || ! python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("username")=="lab_yamada" else 1)' "$TMP_DIR/whoami.json"; then
  echo "FAIL: expected password-only session to work on vulnerable main (HTTP ${code})" >&2
  exit 1
fi
echo "REPRODUCED Layer 2: lab_yamada got a working VPN session without any second factor."

echo "=== [3] Reach & privilege: sales user reads HR/pricing shares, direct port open, DB role is SUPERUSER ==="
curl --noproxy '*' -fsS -m 5 -H "Authorization: Bearer ${YAMADA_TOKEN}" "${BASE_URL}/tunnel/shares/hr/files" > "$TMP_DIR/hr.json"
curl --noproxy '*' -fsS -m 5 -H "Authorization: Bearer ${YAMADA_TOKEN}" "${BASE_URL}/tunnel/shares/pricing/files" > "$TMP_DIR/pricing.json"
python3 - "$TMP_DIR/hr.json" "$TMP_DIR/pricing.json" <<'PY'
import json, pathlib, sys
hr = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
pr = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
hr_text = json.dumps(hr, ensure_ascii=False)
if len(hr.get("files") or []) != 2 or "佐藤 花子" not in hr_text or "鈴木 一郎" not in hr_text:
    sys.exit("FAIL: expected sales user to read 2 HR files on vulnerable main")
if len(pr.get("files") or []) != 1 or "DEMO-BOTTLE-A" not in json.dumps(pr, ensure_ascii=False):
    sys.exit("FAIL: expected sales user to read the pricing file on vulnerable main")
print("REPRODUCED Layer 3a: sales user lab_yamada read the HR share (staff & former staff) and the pricing share.")
PY

direct_resp="$(curl --noproxy '*' -fsS -m 3 "http://127.0.0.1:${DIRECT_PORT}/ready" || true)"
if ! echo "$direct_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-vpn-portal-lab" else 1)' 2>/dev/null; then
  echo "FAIL: expected direct portal port ${DIRECT_PORT} to serve jusnity-vpn-portal-lab" >&2
  exit 1
fi

docker compose exec -T portal python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT usesuper FROM pg_user WHERE usename = current_user")
        if cur.fetchone()[0] is not True:
            sys.exit("FAIL: expected portal_app to be SUPERUSER on vulnerable main")
        cur.execute("UPDATE internal_files SET body = 'ENCRYPTED-BY-DEMO' WHERE share_code = 'hr'")
        if cur.rowcount != 2:
            sys.exit(f"FAIL: expected portal_app to overwrite 2 HR files, rowcount={cur.rowcount}")
    conn.rollback()
print("REPRODUCED Layer 3b: portal_app is SUPERUSER and can overwrite (encrypt) internal files (rolled back).")
PY
echo "REPRODUCED Layer 3c: direct portal port ${DIRECT_PORT} is reachable without the gateway."

echo "=== [4] Auth logging: no login attempt is recorded ==="
code="$(login "$TMP_DIR/bad.json" lab_yamada 'wrong-password')"
if [[ "$code" != "401" ]]; then
  echo "FAIL: expected wrong password to return 401 (HTTP ${code})" >&2
  exit 1
fi
post_logs="$(docker compose exec -T db psql -U postgres -d lab_vpn -t -A -c "SELECT count(*) FROM vpn_auth_logs;")"
if [[ "$post_logs" != "$pre_logs" ]]; then
  echo "FAIL: expected 0 new auth log rows on vulnerable main (pre=${pre_logs}, post=${post_logs})" >&2
  exit 1
fi
echo "REPRODUCED Layer 4: 3 successful + 1 failed login attempts produced 0 rows in vpn_auth_logs."
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
