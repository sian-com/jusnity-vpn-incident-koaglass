"""教材用のリモート接続（VPN）ポータル：脆弱な構成（main ブランチ）。

架空データだけを扱う。実在の製品・組織とは無関係。
"""
import hashlib
import os
import secrets
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request
from psycopg.rows import dict_row
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
app = FastAPI(title="Demo Remote Access Portal")


class LoginIn(BaseModel):
    username: str
    password: str
    otp: Optional[str] = None  # 受け取るだけで検証していない


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def session_account(conn: psycopg.Connection, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        return None
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT a.account_id, a.username, a.display_name, a.group_name
            FROM vpn_sessions s JOIN vpn_accounts a ON a.account_id = s.account_id
            WHERE s.token_sha256 = %s AND s.expires_at > now()
            """,
            (sha256_hex(token),),
        )
        return cur.fetchone()


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM vpn_accounts")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-vpn-portal-lab", "variant": "vulnerable-main", "accounts_seeded": cnt}


@app.post("/vpn/login")
def vpn_login(body: LoginIn, request: Request):
    with get_conn() as conn:
        with conn.cursor() as cur:
            # 穴1：アカウントの状態（退職・停止）も共用かどうかも見ず、平文のパスワードを比べるだけ
            cur.execute(
                "SELECT account_id, username FROM vpn_accounts WHERE username = %s AND password_plain = %s",
                (body.username, body.password),
            )
            acc = cur.fetchone()
        if not acc:
            # 穴4：失敗したログイン試行を記録しない
            raise HTTPException(status_code=401, detail="invalid_credentials")
        # 穴2：多要素認証（body.otp）を検証せず、パスワードだけでセッションを発行する
        token = secrets.token_urlsafe(32)
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO vpn_sessions (token_sha256, account_id) VALUES (%s, %s)",
                (sha256_hex(token), acc["account_id"]),
            )
        conn.commit()
    # 穴4：成功したログインも記録しない
    return {"session_token": token, "username": acc["username"]}


@app.get("/tunnel/whoami")
def whoami(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acc = session_account(conn, authorization)
    if not acc:
        raise HTTPException(status_code=401, detail="authentication_required")
    return {"username": acc["username"], "display_name": acc["display_name"], "group": acc["group_name"]}


@app.get("/tunnel/shares")
def list_shares(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acc = session_account(conn, authorization)
        if not acc:
            raise HTTPException(status_code=401, detail="authentication_required")
        with conn.cursor() as cur:
            # 穴3：利用許可（share_grants）を見ずに全部の共有フォルダを見せる
            cur.execute("SELECT share_code, title FROM lab_shares ORDER BY share_code")
            rows = cur.fetchall()
    return {"shares": rows}


@app.get("/tunnel/shares/{share_code}/files")
def share_files(share_code: str, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acc = session_account(conn, authorization)
        if not acc:
            raise HTTPException(status_code=401, detail="authentication_required")
        with conn.cursor() as cur:
            # 穴3：VPN に入れた人はどの共有フォルダの中身でも読める
            cur.execute(
                "SELECT file_id, file_name, body FROM internal_files WHERE share_code = %s ORDER BY file_id",
                (share_code,),
            )
            rows = cur.fetchall()
    return {"share": share_code, "files": rows}
