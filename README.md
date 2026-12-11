# jusnity-vpn-incident-koaglass

興亜硝子株式会社が公表したサイバー攻撃（ランサムウェア）の調査結果「[弊社へのサイバー攻撃に関する調査結果について](https://www.koaglass.co.jp/wp-content/uploads/2026/07/News_20260722_jp.pdf)」（2026年7月22日）で、初期侵入の経路とされた SSL-VPN と、再発防止策として挙げられた論点（悪用されたアカウントのリセット・削除、パスワード管理の強化、VPN への多要素認証の導入）を手がかりに、リモート接続の入口とその先の構造上の穴を、ローカル環境（`127.0.0.1`）だけで再現・修正演習できる非公式の学習用リポジトリです。

- 公式のお知らせ一覧（会社概要ページ）：<https://www.koaglass.co.jp/about/>
- 解説記事：[VPN 経由のランサムウェア被害を構造から学ぶ（Jusnity）](https://jusnity.shian.space/blog/vpn-incident-koaglass/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**であり、興亜硝子株式会社と提携・認定・公式の関係にはありません。
> - 公式発表は、侵入の手段（VPN 機器の脆弱性か、認証情報の悪用か）、VPN 機器の製品名・版・CVE、影響を受けた件数を公表していません。本教材は **「認証情報を悪用された場合」の筋書きを教材用に仮に置いたもの**で、本件の原因を示すものではありません。既知の CVE を突くコードは含みません。
> - VPN 機器そのものは再現していません。「VPN ポータル」は教材用に自作した小さな Web アプリ（FastAPI）で、社内ファイルサーバーは DB の表で模しています。
> - 第三者が管理するシステムへ検証スクリプトや特殊なリクエストを実行しないでください。実在する個人情報や認証情報を投入しないでください。データはすべて架空です（山田 太郎、東京都サンプル区、`090-0000-00xx`、`@example.invalid` など）。
> - 教材用のデモ資格情報（固定パスワード・固定 TOTP 秘密鍵・固定 DB パスワード）を含む意図的な脆弱環境です。インターネットへ公開したり、本番・社内システムへ流用したりしないでください。
> - **隔離条件**：共有ネットワークに接続された端末で実行する場合は **Docker Engine 28.0.0 以降**を推奨します（Engine 28.0.0 未満では `127.0.0.1` にバインドした公開ポートへ同一 L2 セグメントの他端末から到達できる場合があるため、旧版では隔離された演習環境でのみ実行してください）。起動中は不審な外部サイトをブラウザで閲覧しないでください。演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを削除してください。

## ブランチ構成（演習用）

| ブランチ | 中身 | 用途 |
|---|---|---|
| `main` | **脆弱な構成のみ** ＋ `scripts/reproduce.sh` | 穴の再現と、人または AI エージェントによる多層修正の練習（解答なし） |
| `solution` | **多層修正済み構成** ＋ `scripts/verify_fixed.sh` | 修正後の答え合わせ用（`git checkout solution` で確認） |

## 構成図（`main` ブランチ）

```text
[リモートの利用者・攻撃者]
   │  POST /vpn/login {username, password, otp}
   ├──▶ [VPN ゲートウェイ役 nginx :25020] ──▶ [VPN ポータル FastAPI :8000] ──▶ [PostgreSQL lab_vpn]
   │       ・退職者アカウント lab_former_suzuki と保守業者の共用アカウント lab_vendor_maint がログインできる（層1）
   │       ・パスワードは平文保存。TOTP の秘密鍵は登録済みだが otp を検証しない（層1・層2）
   │       ・VPN に入れば利用許可（share_grants）に関係なく人事・価格の共有フォルダまで読める（層3）
   │       ・ログイン試行（成功・失敗）が vpn_auth_logs に記録されない（層4）
   └──(直通ポート漏れ)──▶ [VPN ポータル直通 :25021] / [SUPERUSER の DB ロール portal_app：ファイルの書き換え・削除が可能]
```

`solution` ブランチでは直通ポートを閉じ、DB を外部に出ない内部ネットワークに置き、ゲートウェイ（既定 `:25022`）だけを公開します。

## 公式発表の事実と教材用に創作した実装の境界

公式の調査結果（2026年7月22日）は画像の PDF です。下の左列は、会社概要ページのお知らせ本文と、PDF を目で読んだ内容の要約です。引用するときは原本を確認してください。

| 公式発表で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではありません） |
|---|---|
| 情報システムが外部からサイバー攻撃（ランサムウェア）を受け、社内サーバーの一部が暗号化された。外部専門家の支援のもと、被害範囲・原因・侵入経路を調べ、2026年7月22日に調査結果を公表した | VPN ポータル（FastAPI）、ゲートウェイ役（nginx）、PostgreSQL の3サービスだけで、入口から社内データまでの経路を最小構成で置き換えた |
| 調査の結果、攻撃者は **SSL-VPN を経由して社内ネットワークに侵入し、ランサムウェアを実行した可能性が高い**。侵入の手段（機器の脆弱性か認証情報の悪用か）、製品名・版・CVE は公表されていない | 侵入の手段は **教材用の仮定** として「有効な認証情報でログインされた場合」の筋書きにした。製品の脆弱性は再現しない |
| 再発防止策として、**悪用されたアカウントのリセット・削除**、**パスワード管理の強化** を実施済み | **層1（アカウント管理・資格情報）**：`main` に退職者アカウント・共用アカウント・平文パスワードを置き、`solution` で無効化とハッシュ化（pgcrypto の bcrypt）を行う |
| VPN は停止中で、再開時には **多要素認証を導入** し、方式を IPsec-VPN に変更する予定 | **層2（多要素認証）**：`main` は登録済みの TOTP を検証しない。`solution` でパスワードと TOTP（RFC 6238：同一コードのリプレイ防止を含む）およびログイン試行のレート制限を必須にする。IPsec-VPN への方式変更は再現しない |
| 攻撃者により、個人情報を含むファイル等がサーバーから持ち出された可能性が高い。対象は取引先の役職員の連絡先、技術・製品情報、取引・価格情報、従業員（退職者を含む）の個人情報など | **層3（侵入後の到達範囲・最小権限）**：教材用に足した関連対策。`main` は VPN に入れば全共有フォルダを読め、DB ロールは SUPERUSER（書き換え＝暗号化・削除が可能）、直通ポートも開いている。`solution` で共有フォルダ単位の利用許可、直通ポートの閉鎖とネットワーク分離、DB の最小権限、非 root 実行にする |
| インシデント対応時に導入した EDR による監視を継続している | **層4（認証ログ）**：教材用に足した関連対策。`main` はログイン試行を記録しない。`solution` で成功・失敗の全試行を、パスワードやワンタイムコードを含めずに `vpn_auth_logs` へ記録する（EDR 自体は再現しない） |
| 影響を受けた件数・人数、攻撃者の名前、身代金要求の有無は公表されていない（読めた範囲） | 件数・人名・製品名はすべて架空。本件の数値として扱わない |

## 必要環境

- **OS / シェル**：macOS / Linux（Windows の場合は WSL2）
- **Docker / Docker Compose v2**：Docker Engine 28.0.0 以降を推奨（`docker version --format '{{.Server.Version}}'` で確認）
- **コマンド**：`curl`、`bash`、`python3`
- **ポート**：環境変数 `LAB_PORT`（既定は `main` が `25020`、`solution` が `25022`）と `LAB_DIRECT_PORT`（既定 `25021`、`main` のみ）で変更できます（`.env` ではなくシェルの環境変数で Compose とスクリプトの両方に渡してください）。

## 架空のデモアカウント

| ユーザー名 | 表示名 | 所属 | 状態 | パスワード | TOTP 秘密鍵（Base32） | 利用許可 |
|---|---|---|---|---|---|---|
| `lab_yamada` | 山田 太郎 | 営業 | 在籍 | `Demo-Sales-2026!` | `LABYAMADATOTP234` | `sales` |
| `lab_sato` | 佐藤 花子 | 人事 | 在籍 | `Demo-Hr-2026!` | `LABSATOHANAKO567` | `hr` |
| `lab_former_suzuki` | 鈴木 一郎 | 人事 | 退職（未削除） | `Summer2024` | `LABSUZUKIRETIRED` | （`hr`） |
| `lab_vendor_maint` | 保守業者（共用） | 保守 | 共用 | `vendor123` | `LABVENDORSHARED2` | なし |

TOTP は RFC 6238（SHA-1、6桁、30秒）です。コードは次のように手元で計算できます。

```bash
python3 -c 'import base64,hmac,hashlib,struct,time,sys; k=base64.b32decode(sys.argv[1]); h=hmac.new(k,struct.pack(">Q",int(time.time())//30),hashlib.sha1).digest(); o=h[-1]&15; print("%06d"%((struct.unpack(">I",h[o:o+4])[0]&0x7fffffff)%1000000))' LABYAMADATOTP234
```

## 演習の手順

### 1. 脆弱構成を起動して穴を再現する

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

### 2. 4つの層を修正する

API の形（`POST /vpn/login` に `{"username", "password", "otp"}`、成功時は `{"session_token"}`、以降は `Authorization: Bearer <token>`）は変えずに直します。

1. **アカウント管理・資格情報層**：退職者（`account_status = 'retired'`）と停止中のアカウント、保守業者の共用アカウント `lab_vendor_maint` は、正しいパスワードと TOTP を出してもログインできないようにする。パスワードを平文で保存せず、ソルト付きの遅いハッシュ（bcrypt など）で保存する。在籍者 `lab_yamada`・`lab_sato` は引き続きログインできること。
2. **多要素認証層**：`POST /vpn/login` でパスワードに加えて `otp`（`vpn_accounts.mfa_secret` による TOTP）を必須にし、`otp` の欠落・誤りは `401` で拒否する。
3. **侵入後の到達範囲・最小権限層**：`/tunnel/shares` と `/tunnel/shares/{share_code}/files` で `share_grants` に基づく利用許可を確かめ、許可のない共有フォルダは `403`（または `404`）で拒否する。`docker-compose.yml` のポータル直通ポート（`:25021`）を閉じてゲートウェイ経由だけにし、DB を `internal: true` ネットワークへ隔離し、ポータルを非 root ユーザーで実行し、`db/init.sql` のアプリ接続ロール `portal_app` を SUPERUSER でなくし、`internal_files` の書き換え・削除や `vpn_accounts` の書き換えができない最小権限にする。
4. **認証ログ層**：`POST /vpn/login` のすべての試行（成功・失敗とも）を、パスワードやワンタイムコードを含めずに `vpn_auth_logs`（`username`, `source_ip`, `result`, `reason`）へ記録する。

### 3. 停止・ブランチ切り替え・答え合わせ

`main` と `solution` は Compose のプロジェクト名と既定ポート（`25020` と `25022`）を分けているためポートは衝突しませんが、不要なコンテナ・ボリュームを残さないよう、ブランチを切り替える前に `docker compose down -v` を実行することを推奨します。

```bash
docker compose down -v
git checkout solution
docker compose up -d --build
./scripts/verify_fixed.sh
docker compose down -v
```

`verify_fixed.sh` は4層を別々に検査し、どれか1層でも修正を戻すと失敗します。在籍者のログインと許可された共有フォルダの閲覧（正常系）が動くことも確かめます。

## 関連リンク（Jusnity）

- 解説記事：[VPN 経由のランサムウェア被害を構造から学ぶ（Jusnity）](https://jusnity.shian.space/blog/vpn-incident-koaglass/)
- 実践演習の例題：[Jusnity の例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ（初回相談・見積もり無料）](https://jusnity.shian.space/contact/)

## ライセンス

[MIT License](LICENSE)（Copyright (c) 2026 株式会社志庵）
