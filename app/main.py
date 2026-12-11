"""教材用のリモート接続（VPN）ポータル：多層修正済みの構成（solution ブランチ）。

架空データだけを扱う。実在の製品・組織とは無関係。
"""
import base64
import hashlib
import hmac
import logging
import os
import re
import secrets
import struct
import time
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

DATABASE_URL = os.environ["DATABASE_URL"]
TOTP_STEP_SECONDS = 30
TOTP_DIGITS = 6
TOTP_WINDOW = 1  # 前後1ステップ（±30秒）の時計ずれだけを許す
RATE_WINDOW_SECONDS = 60
USER_IP_MAX_FAILS = 5
IP_MAX_FAILS = 20
DUMMY_BCRYPT_HASH = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
OTP_RE = re.compile(r"^[0-9]{6}$")
SHARE_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

logger = logging.getLogger("portal_app")
app = FastAPI(title="Demo Remote Access Portal", docs_url=None, redoc_url=None, openapi_url=None)


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(max_length=64)
    password: str = Field(max_length=128)
    otp: Optional[str] = Field(default=None, max_length=16)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("Database operation error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def safe_log_str(value: str, limit: int = 64) -> str:
    return value.replace("\x00", "")[:limit]


def has_nul(value: Optional[str]) -> bool:
    return value is not None and "\x00" in value


def totp_at(secret_b32: str, counter: int) -> str:
    key = base64.b32decode(secret_b32.upper() + "=" * ((8 - len(secret_b32) % 8) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** TOTP_DIGITS)
    return f"{code:0{TOTP_DIGITS}d}"


def verify_totp_step(secret_b32: str, otp: str) -> Optional[int]:
    if not OTP_RE.fullmatch(otp):
        return None
    now_counter = int(time.time()) // TOTP_STEP_SECONDS
    matched: Optional[int] = None
    for drift in range(-TOTP_WINDOW, TOTP_WINDOW + 1):
        step = now_counter + drift
        if hmac.compare_digest(totp_at(secret_b32, step), otp):
            matched = step
    return matched


def consume_totp_step(conn: psycopg.Connection, account_id: int, step: int) -> bool:
    """RFC 6238 Section 5.2 に従い、同一または過去のタイムステップの再利用を拒否する。"""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO vpn_totp_used (account_id, last_step)
            VALUES (%s, %s)
            ON CONFLICT (account_id) DO UPDATE
                SET last_step = EXCLUDED.last_step
            WHERE vpn_totp_used.last_step < EXCLUDED.last_step
            RETURNING last_step
            """,
            (account_id, step),
        )
        ok = cur.fetchone() is not None
    conn.commit()
    return ok


def client_ip(request: Request) -> str:
    raw = request.headers.get("x-real-ip") or (request.client.host if request.client else "") or "unknown"
    return safe_log_str(raw, 64) or "unknown"


def is_rate_limited(conn: psycopg.Connection, user_bucket: str, ip_bucket: str) -> bool:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT 1 FROM vpn_login_rate_limits
            WHERE window_start > now() - (%s * interval '1 second')
              AND (
                    (bucket_key = %s AND fail_count >= %s)
                 OR (bucket_key = %s AND fail_count >= %s)
              )
            """,
            (RATE_WINDOW_SECONDS, user_bucket, USER_IP_MAX_FAILS, ip_bucket, IP_MAX_FAILS),
        )
        return cur.fetchone() is not None


def record_auth(conn: psycopg.Connection, username: str, source_ip: str, result: str, reason: str) -> None:
    # 層4：パスワードとワンタイムコードは記録しない
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO vpn_auth_logs (username, source_ip, result, reason) VALUES (%s, %s, %s, %s)",
            (safe_log_str(username, 64), safe_log_str(source_ip, 64), result, reason),
        )
    conn.commit()


def record_auth_failure(
    conn: psycopg.Connection,
    username: str,
    source_ip: str,
    reason: str,
    user_bucket: str,
    ip_bucket: str,
) -> None:
    with conn.cursor() as cur:
        for bucket in (user_bucket, ip_bucket):
            cur.execute(
                """
                INSERT INTO vpn_login_rate_limits (bucket_key, fail_count, window_start)
                VALUES (%s, 1, now())
                ON CONFLICT (bucket_key) DO UPDATE SET
                    fail_count = CASE
                        WHEN vpn_login_rate_limits.window_start <= now() - (%s * interval '1 second') THEN 1
                        ELSE vpn_login_rate_limits.fail_count + 1
                    END,
                    window_start = CASE
                        WHEN vpn_login_rate_limits.window_start <= now() - (%s * interval '1 second') THEN now()
                        ELSE vpn_login_rate_limits.window_start
                    END
                """,
                (bucket, RATE_WINDOW_SECONDS, RATE_WINDOW_SECONDS),
            )
    record_auth(conn, username, source_ip, "failure", reason)


def session_account(conn: psycopg.Connection, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT a.account_id, a.username, a.display_name, a.group_name
            FROM vpn_sessions s JOIN vpn_accounts a ON a.account_id = s.account_id
            WHERE s.token_sha256 = %s AND s.expires_at > now()
              AND a.account_status = 'active' AND a.is_shared = FALSE
            """,
            (sha256_hex(token),),
        )
        return cur.fetchone()


def require_account(conn: psycopg.Connection, authorization: Optional[str]) -> dict:
    acc = session_account(conn, authorization)
    if not acc:
        raise HTTPException(status_code=401, detail="authentication_required")
    return acc


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM vpn_accounts")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-vpn-portal-lab", "variant": "hardened-solution", "accounts_seeded": cnt}


@app.post("/vpn/login")
def vpn_login(body: LoginIn, request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    ip = client_ip(request)
    log_user = safe_log_str(body.username, 64)
    user_bucket = f"u:{ip}:{log_user}"
    ip_bucket = f"ip:{ip}"
    with get_conn() as conn:
        if is_rate_limited(conn, user_bucket, ip_bucket):
            record_auth(conn, log_user, ip, "failure", "rate_limited")
            raise HTTPException(
                status_code=429,
                detail="too_many_attempts",
                headers={"Retry-After": str(RATE_WINDOW_SECONDS)},
            )
        if has_nul(body.username) or has_nul(body.password):
            with conn.cursor() as cur:
                cur.execute("SELECT crypt('dummy', %s)", (DUMMY_BCRYPT_HASH,))
            record_auth_failure(conn, log_user, ip, "bad_credentials", user_bucket, ip_bucket)
            raise HTTPException(status_code=401, detail="invalid_credentials")
        with conn.cursor() as cur:
            # 層1：平文比較をやめ、bcrypt ハッシュと照合する
            cur.execute(
                """
                SELECT account_id, username, account_status, is_shared, mfa_secret,
                       (password_hash = crypt(%s, password_hash)) AS password_ok
                FROM vpn_accounts WHERE username = %s
                """,
                (body.password, body.username),
            )
            acc = cur.fetchone()
            if not acc:
                # 存在しないユーザーでも同等の bcrypt 計算時間を使いタイミング差での列挙を防ぐ
                cur.execute("SELECT crypt(%s, %s)", (body.password, DUMMY_BCRYPT_HASH))
        if not acc or not acc["password_ok"]:
            record_auth_failure(conn, log_user, ip, "bad_credentials", user_bucket, ip_bucket)
            raise HTTPException(status_code=401, detail="invalid_credentials")
        # 層1：退職・停止・共用のアカウントは、パスワードと TOTP が正しくても入れない
        if acc["account_status"] != "active" or acc["is_shared"]:
            record_auth_failure(conn, log_user, ip, "account_inactive", user_bucket, ip_bucket)
            raise HTTPException(status_code=401, detail="invalid_credentials")
        # 層2：TOTP による多要素認証とリプレイ防止を必須にする
        if not body.otp:
            record_auth_failure(conn, log_user, ip, "mfa_required", user_bucket, ip_bucket)
            raise HTTPException(status_code=401, detail="mfa_required")
        matched_step = verify_totp_step(acc["mfa_secret"], body.otp)
        if matched_step is None:
            record_auth_failure(conn, log_user, ip, "mfa_invalid", user_bucket, ip_bucket)
            raise HTTPException(status_code=401, detail="mfa_invalid")
        if not consume_totp_step(conn, acc["account_id"], matched_step):
            record_auth_failure(conn, log_user, ip, "mfa_replay", user_bucket, ip_bucket)
            raise HTTPException(status_code=401, detail="mfa_invalid")
        token = secrets.token_urlsafe(32)
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO vpn_sessions (token_sha256, account_id) VALUES (%s, %s)",
                (sha256_hex(token), acc["account_id"]),
            )
            cur.execute(
                "UPDATE vpn_login_rate_limits SET fail_count = 0 WHERE bucket_key = %s",
                (user_bucket,),
            )
        conn.commit()
        record_auth(conn, log_user, ip, "success", "ok")
    return {"session_token": token, "username": acc["username"]}


@app.get("/tunnel/whoami")
def whoami(response: Response, authorization: Optional[str] = Header(default=None)):
    response.headers["Cache-Control"] = "no-store"
    with get_conn() as conn:
        acc = require_account(conn, authorization)
    return {"username": acc["username"], "display_name": acc["display_name"], "group": acc["group_name"]}


@app.get("/tunnel/shares")
def list_shares(response: Response, authorization: Optional[str] = Header(default=None)):
    response.headers["Cache-Control"] = "no-store"
    with get_conn() as conn:
        acc = require_account(conn, authorization)
        with conn.cursor() as cur:
            # 層3：利用許可のある共有フォルダだけを見せる
            cur.execute(
                """
                SELECT s.share_code, s.title
                FROM lab_shares s JOIN share_grants g ON g.share_code = s.share_code
                WHERE g.account_id = %s ORDER BY s.share_code
                """,
                (acc["account_id"],),
            )
            rows = cur.fetchall()
    return {"shares": rows}


@app.get("/tunnel/shares/{share_code}/files")
def share_files(share_code: str, response: Response, authorization: Optional[str] = Header(default=None)):
    response.headers["Cache-Control"] = "no-store"
    if not SHARE_CODE_RE.fullmatch(share_code):
        raise HTTPException(status_code=403, detail="share_not_permitted")
    with get_conn() as conn:
        acc = require_account(conn, authorization)
        with conn.cursor() as cur:
            # 層3：利用許可が無ければ、存在の有無も含めて同じ 403 を返す
            cur.execute(
                "SELECT 1 FROM share_grants WHERE account_id = %s AND share_code = %s",
                (acc["account_id"], share_code),
            )
            if cur.fetchone() is None:
                raise HTTPException(status_code=403, detail="share_not_permitted")
            cur.execute(
                "SELECT file_id, file_name, body FROM internal_files WHERE share_code = %s ORDER BY file_id",
                (share_code,),
            )
            rows = cur.fetchall()
    return {"share": share_code, "files": rows}
