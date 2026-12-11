-- 教材用の架空データ（実在の組織・人物・製品とは無関係）
-- 構成の穴：アプリ接続ロールが SUPERUSER（侵入後にファイルの書き換え＝暗号化や削除ができる）
CREATE ROLE portal_app WITH LOGIN SUPERUSER PASSWORD 'portal_app_demo_pass';

-- リモート接続（VPN）アカウント
-- 穴：退職者のアカウントと保守業者の共用アカウントが残り、パスワードは平文で保存されている
-- mfa_secret（TOTP の秘密鍵）は登録済みだが、ログイン時に検証されていない
CREATE TABLE vpn_accounts (
    account_id      INTEGER PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,
    display_name    TEXT NOT NULL,
    group_name      TEXT NOT NULL,
    account_status  TEXT NOT NULL CHECK (account_status IN ('active', 'retired', 'disabled')),
    is_shared       BOOLEAN NOT NULL DEFAULT FALSE,
    password_plain  TEXT NOT NULL,
    mfa_secret      TEXT NOT NULL,
    note            TEXT
);

INSERT INTO vpn_accounts (account_id, username, display_name, group_name, account_status, is_shared, password_plain, mfa_secret, note) VALUES
    (1, 'lab_yamada',        '山田 太郎',       'sales',  'active',  FALSE, 'Demo-Sales-2026!', 'LABYAMADATOTP234', '営業部'),
    (2, 'lab_sato',          '佐藤 花子',       'hr',     'active',  FALSE, 'Demo-Hr-2026!',    'LABSATOHANAKO567', '総務人事部'),
    (3, 'lab_former_suzuki', '鈴木 一郎',       'hr',     'retired', FALSE, 'Summer2024',       'LABSUZUKIRETIRED', '2025-03-31 退職（アカウント未削除）'),
    (4, 'lab_vendor_maint',  '保守業者（共用）', 'vendor', 'active',  TRUE,  'vendor123',        'LABVENDORSHARED2', '機器保守用の共用アカウント');

CREATE TABLE vpn_sessions (
    session_id    BIGSERIAL PRIMARY KEY,
    token_sha256  TEXT NOT NULL UNIQUE,
    account_id    INTEGER NOT NULL REFERENCES vpn_accounts(account_id),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL DEFAULT now() + interval '8 hours'
);

-- 社内ファイルサーバー（共有フォルダ）を表で模したもの
CREATE TABLE lab_shares (
    share_code  TEXT PRIMARY KEY,
    title       TEXT NOT NULL
);

INSERT INTO lab_shares (share_code, title) VALUES
    ('sales',   '営業共有（取引先連絡先）'),
    ('hr',      '人事共有（従業員・退職者）'),
    ('pricing', '価格情報');

-- 共有フォルダの利用許可。穴：表はあるがポータルが参照していない
CREATE TABLE share_grants (
    account_id  INTEGER NOT NULL REFERENCES vpn_accounts(account_id),
    share_code  TEXT NOT NULL REFERENCES lab_shares(share_code),
    PRIMARY KEY (account_id, share_code)
);

INSERT INTO share_grants (account_id, share_code) VALUES
    (1, 'sales'),
    (2, 'hr'),
    (3, 'hr');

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

-- 認証ログ。穴：表はあるがログイン試行が一切記録されない
CREATE TABLE vpn_auth_logs (
    log_id      BIGSERIAL PRIMARY KEY,
    username    TEXT,
    source_ip   TEXT,
    result      TEXT NOT NULL,
    reason      TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
