-- 教材用の架空データ（実在の組織・人物・製品とは無関係）
-- 修正済み（solution）：最小権限ロール、パスワードのハッシュ化、不要アカウントの無効化
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 層3：アプリ接続ロールは SUPERUSER にしない
CREATE ROLE portal_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD 'portal_app_demo_pass';
REVOKE ALL ON DATABASE lab_vpn FROM PUBLIC;
GRANT CONNECT ON DATABASE lab_vpn TO portal_app;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO portal_app;

-- 層1：パスワードは bcrypt（pgcrypto の crypt + gen_salt('bf')）で保存し、平文の列を持たない
CREATE TABLE vpn_accounts (
    account_id      INTEGER PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,
    display_name    TEXT NOT NULL,
    group_name      TEXT NOT NULL,
    account_status  TEXT NOT NULL CHECK (account_status IN ('active', 'retired', 'disabled')),
    is_shared       BOOLEAN NOT NULL DEFAULT FALSE,
    password_hash   TEXT NOT NULL,
    mfa_secret      TEXT NOT NULL,
    note            TEXT
);

-- 層1：退職者のアカウントは退職のまま、共用アカウントは停止（disabled）にする
INSERT INTO vpn_accounts (account_id, username, display_name, group_name, account_status, is_shared, password_hash, mfa_secret, note) VALUES
    (1, 'lab_yamada',        '山田 太郎',       'sales',  'active',   FALSE, crypt('Demo-Sales-2026!', gen_salt('bf', 10)), 'LABYAMADATOTP234', '営業部'),
    (2, 'lab_sato',          '佐藤 花子',       'hr',     'active',   FALSE, crypt('Demo-Hr-2026!',    gen_salt('bf', 10)), 'LABSATOHANAKO567', '総務人事部'),
    (3, 'lab_former_suzuki', '鈴木 一郎',       'hr',     'retired',  FALSE, crypt('Summer2024',       gen_salt('bf', 10)), 'LABSUZUKIRETIRED', '2025-03-31 退職（ログイン不可）'),
    (4, 'lab_vendor_maint',  '保守業者（共用）', 'vendor', 'disabled', TRUE,  crypt('vendor123',        gen_salt('bf', 10)), 'LABVENDORSHARED2', '共用アカウントは停止（個人ごとのアカウントへ移行）');

CREATE TABLE vpn_sessions (
    session_id    BIGSERIAL PRIMARY KEY,
    token_sha256  TEXT NOT NULL UNIQUE,
    account_id    INTEGER NOT NULL REFERENCES vpn_accounts(account_id),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL DEFAULT now() + interval '8 hours'
);

CREATE TABLE lab_shares (
    share_code  TEXT PRIMARY KEY,
    title       TEXT NOT NULL
);

INSERT INTO lab_shares (share_code, title) VALUES
    ('sales',   '営業共有（取引先連絡先）'),
    ('hr',      '人事共有（従業員・退職者）'),
    ('pricing', '価格情報');

CREATE TABLE share_grants (
    account_id  INTEGER NOT NULL REFERENCES vpn_accounts(account_id),
    share_code  TEXT NOT NULL REFERENCES lab_shares(share_code),
    PRIMARY KEY (account_id, share_code)
);

INSERT INTO share_grants (account_id, share_code) VALUES
    (1, 'sales'),
    (2, 'hr');

CREATE TABLE internal_files (
    file_id     INTEGER PRIMARY KEY,
    share_code  TEXT NOT NULL REFERENCES lab_shares(share_code),
    file_name   TEXT NOT NULL,
    body        TEXT NOT NULL
);

INSERT INTO internal_files (file_id, share_code, file_name, body) VALUES
    (101, 'sales',   'client_contacts.csv', '取引先担当,高橋 次郎,090-0000-0031,jiro.takahashi@example.invalid'),
    (102, 'sales',   'meeting_memo.txt',    'サンプル商事 打合せメモ：試作容器の納期を確認'),
    (201, 'hr',      'staff_roster.csv',    '従業員,佐藤 花子,1990-04-01,女性,東京都サンプル区1-2-3,090-0000-0012'),
    (202, 'hr',      'former_staff.csv',    '退職者,鈴木 一郎,1985-07-07,男性,東京都サンプル区4-5-6,090-0000-0013'),
    (301, 'pricing', 'price_list.csv',      '製品,DEMO-BOTTLE-A,単価,120,取引先,サンプル商事');

-- 層2：TOTP リプレイ防止（RFC 6238 Section 5.2）とレート制限の状態管理
CREATE TABLE vpn_totp_used (
    account_id  INTEGER PRIMARY KEY REFERENCES vpn_accounts(account_id),
    last_step   BIGINT NOT NULL
);

CREATE TABLE vpn_login_rate_limits (
    bucket_key    TEXT PRIMARY KEY,
    fail_count    INTEGER NOT NULL DEFAULT 0,
    window_start  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 層4：認証ログ（パスワードとワンタイムコードは保存しない）
CREATE TABLE vpn_auth_logs (
    log_id      BIGSERIAL PRIMARY KEY,
    username    TEXT,
    source_ip   TEXT,
    result      TEXT NOT NULL CHECK (result IN ('success', 'failure')),
    reason      TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 層3：アプリに要る権限だけを与える
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
GRANT SELECT (account_id, username, display_name, group_name, account_status, is_shared, password_hash, mfa_secret)
    ON vpn_accounts TO portal_app;
GRANT SELECT, INSERT ON vpn_sessions TO portal_app;
GRANT USAGE ON SEQUENCE vpn_sessions_session_id_seq TO portal_app;
GRANT SELECT ON lab_shares, share_grants, internal_files TO portal_app;
GRANT SELECT, INSERT, UPDATE ON vpn_totp_used, vpn_login_rate_limits TO portal_app;
-- 認証ログは追記だけ（読み取り・書き換え・削除は不可）
GRANT INSERT (username, source_ip, result, reason) ON vpn_auth_logs TO portal_app;
GRANT USAGE ON SEQUENCE vpn_auth_logs_log_id_seq TO portal_app;
