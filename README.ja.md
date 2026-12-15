# DragPass Keeper

[DragPass Chrome Extension](https://chromewebstore.google.com/detail/blindfold/cmgjlocmnppfpknaipdfodjhbplnhimk?hl=ko&utm_source=ext_sidebar)（**v1.0.2**）向けの、オープンソースなネイティブ鍵カストディ用ヘルパーです。RSA / AES の暗号処理を実行し、秘密鍵のマテリアルを保持することで、秘密鍵がブラウザに入らないようにします。ソースが公開されているため、鍵の扱いを確認できます。

<sub>[English](README.md) | [한국어](README.ko.md) | 日本語</sub>

ライセンスは [Apache-2.0](LICENSE) です。

このヘルパーは、デバイス鍵を OS ネイティブの暗号化ボールトに安全に保管します。

- **macOS**: Keychain
- **Linux**: Secret Service API（GNOME Keyring / KDE Wallet）
- **Windows**: Credential Manager

## ダウンロード

最新リリースは [Releases ページ](https://github.com/dragpass/keeper/releases) からダウンロードしてください。

### 提供パッケージ

- **macOS**:
  - `dragpass-keeper-macos-x86_64.pkg`（Intel）
  - `dragpass-keeper-macos-arm64.pkg`（Apple Silicon）
- **Linux**:
  - `dragpass-keeper-linux-x86_64.deb`（x86_64/amd64）
  - `dragpass-keeper-linux-arm64.deb`（ARM64）
  - glibc 2.31 以降が必要です。Ubuntu 20.04、Debian 11、またはそれ以降のリリースで動作します。
- **Windows**: `dragpass-keeper.exe`（x64 インストーラー）

## ダウンロードの検証

すべてのリリースには `SHA256SUMS`、`dragpass-keeper.spdx.json`、GitHub
Artifact Attestation が含まれます。これにより、パッケージが公開 Keeper
リポジトリのタグ付きソースとビルドワークフローから生成されたこと、および
依存関係を検証できます。

### 1. SHA-256 の検証

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

### 2. ビルド来歴の検証

GitHub CLI がインストールされた環境で実行します。

```bash
gh attestation verify dragpass-keeper.exe --repo dragpass/keeper \
  --signer-workflow dragpass/keeper/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z --deny-self-hosted-runners
gh attestation verify dragpass-keeper.exe --repo dragpass/keeper \
  --predicate-type https://spdx.dev/Document/v2.3 \
  --signer-workflow dragpass/keeper/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z --deny-self-hosted-runners
```

macOS または Linux では、ファイル名をダウンロードしたパッケージ名に置き換えて
ください。オフライン検証には、オンライン時に GitHub trusted root を保存し、
リリースの対応する provenance bundle も保管します。

```bash
gh attestation trusted-root > trusted_root.jsonl
gh attestation verify dragpass-keeper.exe --repo dragpass/keeper \
  --bundle linux-windows-provenance.sigstore.json \
  --custom-trusted-root trusted_root.jsonl \
  --signer-workflow dragpass/keeper/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z --deny-self-hosted-runners
gh attestation verify dragpass-keeper.exe --repo dragpass/keeper \
  --bundle linux-windows-sbom.sigstore.json \
  --custom-trusted-root trusted_root.jsonl \
  --predicate-type https://spdx.dev/Document/v2.3 \
  --signer-workflow dragpass/keeper/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z --deny-self-hosted-runners
```

リリースの `dragpass-keeper.spdx.json` は、タグ付きソースから生成された SPDX
JSON SBOM です。各リリース成果物には、個別の SBOM attestation で関連付けられます。

### 3. オプションの GPG 検証

Keeper の GPG 署名 secret が設定されたリリースでは、最終版 `SHA256SUMS` を
除くリリース成果物に detached `.sig` ファイルも含まれます。

#### 公開鍵のインポート

```bash
# Download and import the public key
curl https://raw.githubusercontent.com/dragpass/keeper/main/GPG_PUBLIC_KEY.asc | gpg --import
```

または [GPG_PUBLIC_KEY.asc](GPG_PUBLIC_KEY.asc) から手動でインポートしてください。

**鍵のフィンガープリント**: `66DF 4017 8A5F 6F66 EAAF 318A 3FC4 1856 9192 8FDC`

#### 署名の検証

```bash
# For macOS (Intel)
gpg --verify dragpass-keeper-macos-x86_64.pkg.sig dragpass-keeper-macos-x86_64.pkg

# For macOS (Apple Silicon)
gpg --verify dragpass-keeper-macos-arm64.pkg.sig dragpass-keeper-macos-arm64.pkg

# For Linux (x86_64)
gpg --verify dragpass-keeper-linux-x86_64.deb.sig dragpass-keeper-linux-x86_64.deb

# For Linux (ARM64)
gpg --verify dragpass-keeper-linux-arm64.deb.sig dragpass-keeper-linux-arm64.deb

# For Windows
gpg --verify dragpass-keeper.exe.sig dragpass-keeper.exe
```

次のような出力が表示されるはずです。
```
gpg: Good signature from "JinHyeok Hong <vjinhyeokv@gmail.com>" [ultimate]
```

## インストール後に生成されるファイル

### macOS

`.pkg` ファイルをインストールすると、次のファイルが生成されます。

- `/Library/Application Support/DragPass/dragpass-keeper` - メイン実行ファイル
- `/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.dragpass.keeper.json` - Chrome Native Messaging マニフェスト

**鍵の保管先**: macOS Keychain

### Linux

`.deb` ファイルをインストールすると、次のファイルが生成されます。

- `/opt/dragpass/dragpass-keeper` - メイン実行ファイル
- `/etc/opt/chrome/native-messaging-hosts/com.dragpass.keeper.json` - Chrome マニフェスト
- `/etc/chromium/native-messaging-hosts/com.dragpass.keeper.json` - Chromium マニフェスト

**鍵の保管先**: Secret Service API（GNOME Keyring / KDE Wallet）

### Windows

`.exe` インストーラーを実行すると、次のファイルが生成されます。

**64 ビットシステム:**
- `C:\Program Files\DragPass\`
  - `dragpass-keeper.exe` - メイン実行ファイル
  - `com.dragpass.keeper.json` - Chrome Native Messaging マニフェスト
  - `unins000.exe` - アンインストーラー
  - `unins000.dat` - アンインストーラーのデータ

**32 ビットシステム:**
- `C:\Program Files (x86)\DragPass\`
  - `dragpass-keeper.exe` - メイン実行ファイル
  - `com.dragpass.keeper.json` - Chrome Native Messaging マニフェスト
  - `unins000.exe` - アンインストーラー
  - `unins000.dat` - アンインストーラーのデータ

**鍵の保管先**: Windows Credential Manager

## API リファレンス

DragPass Keeper は Native Messaging プロトコルを介して Chrome 拡張機能と通信します。すべてのメッセージは、型安全性と拡張性を高めるために **エンベロープパターン** を採用しています。

### メッセージ形式

**リクエスト（エンベロープパターン）:**
```json
{
  "action": "action_name",
  "payload": {
    // action-specific fields
  }
}
```

**成功レスポンス:**
```json
{
  "success": true,
  "data": {
    // action-specific response data
  }
}
```

**エラーレスポンス:**
```json
{
  "success": false,
  "error": "error message"
}
```

---

### ヘルスチェック

#### `ping` - ヘルスチェック

DragPass Keeper が稼働中で応答可能かどうかを確認します。

**リクエスト:**
```json
{
  "action": "ping"
}
```

**レスポンス:**
```json
{
  "success": true,
  "data": {
    "version": "0.0.1",
    "hash": "binary_sha256_hash",
    "path": "/path/to/dragpass-keeper"
  }
}
```

---

### デバイス鍵の管理

#### `device_key_status` - デバイス鍵の状態

デバイス鍵が保存されているかどうかを返します。鍵のバイト列は返しません。

**リクエスト:**
```json
{
  "action": "device_key_status"
}
```

**レスポンス:**
```json
{
  "success": true,
  "data": {
    "present": true
  }
}
```

---

#### `device_key_ensure` - デバイス鍵の確保

鍵が保存されていなければ Keeper 内で 32 バイトのランダムなデバイス鍵を生成して保存します。既にある場合 `created` は `false` です。冪等で、鍵のバイト列は返しません。

**リクエスト:**
```json
{
  "action": "device_key_ensure"
}
```

**レスポンス:**
```json
{
  "success": true,
  "data": {
    "created": true
  }
}
```

---

#### `deletedevicekey` - デバイス鍵の削除

デバイス暗号化鍵をキーストアから削除します。

**リクエスト:**
```json
{
  "action": "deletedevicekey"
}
```

**レスポンス:**
```json
{
  "success": true
}
```

---

#### `reset_device_identity` - デバイスアイデンティティのリセット

サーバー側でアカウントや DB がリセットされた後、ユーザーがこのデバイスで再登録
できるように、デバイスに残るアカウント関連の鍵素材をすべて消去します。アクティブ
鍵ペア、保留中の鍵ペア、セッションコード、デバイス鍵、デバイス ID、アカウントバインディングを削除します。
`server_public_key` はアカウントに依存しない信頼アンカーのため保持されます。冪等
であり（対象が何もなくても成功します）、鍵素材は返さず、削除したスロット名のみを
返します。

**リクエスト:**
```json
{
  "action": "reset_device_identity"
}
```

**レスポンス:**
```json
{
  "success": true,
  "data": {
    "cleared": ["keeper_private_key", "keeper_public_key", "session_code", "device_key"]
  }
}
```

---

#### `device_id_ensure` - デバイス ID の確定

このマシンのデバイス ID を返します (0.0.58)。最初の呼び出しで決めます。保存済みの ID があればそれを、なければ既存の MLS leaf レコードのデバイス ID を、それもなければ `candidate_device_id` を、どれもなければ新しい UUID を使います。保存済みの ID は変わらず、`reset_device_identity` だけが消去します。秘密ではありません。

**リクエスト:**
```json
{
  "action": "device_id_ensure",
  "payload": { "candidate_device_id": "33333333-3333-4333-8333-333333333333" }
}
```

**レスポンス:**
```json
{
  "success": true,
  "data": { "device_id": "33333333-3333-4333-8333-333333333333", "source": "candidate" }
}
```

---

#### `account_binding_set` - アカウントバインディングの設定

App がこのデバイスでサインインしたアカウントを記録します (0.0.58)。Extension が自分でサインインするときに使います。アクティブなアカウント鍵が必要です。記録が変わるたびに `generation` が増え、App がサインイン・サインアップ・復旧の直後に送る `"renew": true` の呼び出しでも増えます。`renew` のない呼び出し (復元したセッション) はサインアウト状態のバインディングをそのままにし、その印を消すのはサインインだけです。身元ではなくヒントであり、サインインの判定はサーバーとアクティブなアカウント鍵が行います。

**リクエスト:**
```json
{
  "action": "account_binding_set",
  "payload": { "account_id": "11111111-1111-4111-8111-111111111111", "alias": "alice" }
}
```

**レスポンス:**
```json
{
  "success": true,
  "data": { "changed": true, "generation": 1 }
}
```

---

#### `device_account_status` - デバイスアカウント状態

デバイス ID、アカウントバインディング、アクティブなアカウント鍵のフィンガープリント、デバイスマスターの有無を返します (0.0.58)。読み取り専用で、鍵素材は返しません。

**リクエスト:**
```json
{
  "action": "device_account_status"
}
```

**レスポンス:**
```json
{
  "success": true,
  "data": {
    "device_id": "33333333-3333-4333-8333-333333333333",
    "account_id": "11111111-1111-4111-8111-111111111111",
    "alias": "alice",
    "generation": 1,
    "account_key_fingerprint": "<sha256 hex of the account public key PEM>",
    "device_master_present": true,
    "signed_out": false
  }
}
```

---

#### `device_signout` - このデバイスからのサインアウト

デバイスマスターを削除し、バインディングをサインアウト状態にします (0.0.58)。アカウント鍵、デバイス鍵、リクエスト署名鍵、MLS leaf は残るため、App でパスワードでサインインするとデバイスが復元されます。冪等です。

**リクエスト:**
```json
{
  "action": "device_signout"
}
```

**レスポンス:**
```json
{
  "success": true,
  "data": { "device_master_removed": true, "closed_group_sessions": 0, "generation": 2 }
}
```

---

#### `account_binding_signout` - バインディングのサインアウト

アカウントバインディングだけをサインアウト状態にし、generation を進めます (0.0.58)。実行したデバイスでの「すべてのデバイスからログアウト」です。アプリで再びログインするまで拡張機能は自動でログインしません。デバイスマスター、アカウントキー、デバイスキー、リクエスト署名キー、MLS leaf は残ります。冪等です。

**Request:**
```json
{
  "action": "account_binding_signout"
}
```

**Response:**
```json
{
  "success": true,
  "data": { "changed": true, "generation": 3 }
}
```

---

#### `personal_dek_adopt` - 拡張機能のデバイスマスターのコピーを取り込む

拡張機能が保持していたデバイスマスター (device-wrapped 個人 DEK) のコピーを Keeper のスロットへ移します (0.0.58)。keychain のプロセスロックを一度保持したまま、サインアウト状態でなく、スロットが空で、コピーが保存済みのデバイス鍵で開けるときだけ書き込みます。それ以外は `adopted` が false で、`reason` は `signed_out` または `slot_occupied` です。開けないコピーは `crypto_failure` です。呼び出し側が送った wrap をスロットに保存する唯一のアクションで、Native Messaging でのみ受け付けます。

**リクエスト:**
```json
{
  "action": "personal_dek_adopt",
  "payload": { "device_wrapped_dek_b64": "<Base64 iv(12) || ciphertext || tag, 60 bytes>" }
}
```

**レスポンス:**
```json
{
  "success": true,
  "data": { "adopted": false, "reason": "slot_occupied" }
}
```

---

### 鍵ペアの管理

#### `generatekeypair` - RSA 鍵ペアの生成

ヘルパー用に新しい RSA-2048 鍵ペアを生成します。サーバー署名の検証が必要です。

**リクエスト:**
```json
{
  "action": "generatekeypair",
  "payload": {
    "challenge_token": "server_provided_challenge_token",
    "signature": "base64_server_signature"
  }
}
```

**レスポンス:**
```json
{
  "success": true,
  "data": {
    "publickey": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
  }
}
```

**補足:**
- サーバーの公開鍵を使って署名を検証します
- 新しい鍵ペアを生成する前に、既存のセッションコードと鍵ペアを削除します
- 秘密鍵と公開鍵の両方を OS のキーストアに保存します

---

#### `getpublickey` - ヘルパー公開鍵の取得

ヘルパーの公開鍵を取得します。

**リクエスト:**
```json
{
  "action": "getpublickey"
}
```

**レスポンス:**
```json
{
  "success": true,
  "data": {
    "publickey": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
  }
}
```

---

#### `getserverpubkey` - サーバー公開鍵の取得

OS のキーストアに保存されているサーバーの公開鍵を取得します。

**リクエスト:**
```json
{
  "action": "getserverpubkey"
}
```

**レスポンス:**
```json
{
  "success": true,
  "data": {
    "publickey": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
  }
}
```

**補足:**
- サーバー公開鍵はバイナリにハードコードされており、初回起動時に初期化されます
- この鍵はサーバーからの署名を検証するために使用されます
- 取得できるよう OS ネイティブのキーストアに保存されます

---

### セッションコードの管理

#### `savesessioncode` - 暗号化されたセッションコードの保存

保留中の鍵ペアを永続ストレージへ昇格させ、セッションコードを保存します。サインアップと別デバイスでのログインの両フローで使用されます。

**リクエスト:**
```json
{
  "action": "savesessioncode",
  "payload": {
    "encrypted_session_code": "base64_encrypted_session_code",
    "signature": "base64_server_signature"
  }
}
```

**レスポンス:**
```json
{
  "success": true,
  "data": {
    "session_code": "decrypted_session_code"
  }
}
```

**処理内容:**
1. サーバーの公開鍵を使って署名を検証します
2. **保留中の鍵ペアを永続ストレージへ昇格させます**（サインアップで生成済みの場合）
   - サインアップフロー: 保留中の鍵ペアが存在する → 昇格
   - 別デバイスでのログインフロー: 保留中の鍵ペアがない → スキップ
3. ヘルパーの秘密鍵を使ってセッションコードを復号します（RSA-OAEP with SHA-256）
4. 復号したセッションコードを OS のキーストアに保存します
5. 復号したセッションコードを返します

**補足:**
- このアクションは、サインアップ鍵ペアのライフサイクルにおける 2 フェーズコミットを完了させます
- サインアップと別デバイスでのログインの両フローで安全に使用できます

---

### サインアップフロー

#### `signalias` - ユーザーエイリアスの署名

鍵ペアを生成し、ユーザーエイリアスに署名します。サインアップ時に使用されます。サインアップが失敗した場合に孤立した鍵が残らないよう、**保留ストレージ** を使用します。

**リクエスト:**
```json
{
  "action": "signalias",
  "payload": {
    "alias": "user_alias"
  }
}
```

**レスポンス:**
```json
{
  "success": true,
  "data": {
    "signature": "base64_signature",
    "publickey": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
  }
}
```

**処理内容:**
1. デバイスがすでに登録済みか（鍵ペアとセッションコードが存在するか）を確認します
2. 新しい RSA-2048 鍵ペアを生成します
3. 鍵ペアを **保留ストレージ** に保存します（まだ永続化しません）
4. 保留中の秘密鍵を使ってエイリアスに署名します（RSA PKCS#1 v1.5 with SHA-256）
5. 署名と保留中の公開鍵を返します

**補足:**
- 鍵ペアは保留ストレージに保存され、`savesessioncode` によって永続ストレージへ昇格されます
- サインアップが失敗した場合（例: 409 Conflict）、リトライ時に保留中の鍵ペアを安全に上書きできます
- これにより、サインアップ失敗時に OS のキーストアへ孤立した鍵ペアが残るのを防ぎます

---

### ログインフロー

#### `signaliaswithtimestamp` - タイムスタンプ付きエイリアス署名

現在のタイムスタンプを付けてユーザーエイリアスに署名します。ログイン認証に使用されます。

**リクエスト:**
```json
{
  "action": "signaliaswithtimestamp",
  "payload": {
    "alias": "user_alias"
  }
}
```

**レスポンス:**
```json
{
  "success": true,
  "data": {
    "signature": "base64_signature",
    "timestamp": 1234567890
  }
}
```

**処理内容:**
1. 現在の Unix タイムスタンプを生成します
2. ペイロード `"alias:timestamp"` を作成します
3. ヘルパーの秘密鍵を使ってペイロードに署名します
4. 署名とタイムスタンプを返します

---

#### `signchallengetoken` - チャレンジトークンの署名

チャレンジトークンを検証して署名します。ログイン検証に使用されます。

**リクエスト:**
```json
{
  "action": "signchallengetoken",
  "payload": {
    "challenge_token": "server_challenge_token",
    "signature": "base64_server_signature"
  }
}
```

**レスポンス:**
```json
{
  "success": true,
  "data": {
    "signature": "base64_helper_signature"
  }
}
```

**処理内容:**
1. サーバーの公開鍵を使って、チャレンジトークンに対するサーバーの署名を検証します
2. ヘルパーの秘密鍵を使ってチャレンジトークンに署名します
3. ヘルパーの署名を返します

---

### 鍵の形式
- **RSA 鍵長**: 2048 ビット
- **秘密鍵の形式**: PKCS#8 PEM
- **公開鍵の形式**: PKIX PEM

### アルゴリズム
- **署名アルゴリズム**: RSA PKCS#1 v1.5 with SHA-256
- **暗号化アルゴリズム**: RSA-OAEP with SHA-256
- **ハッシュ関数**: SHA-256

### 鍵の保管場所

**macOS Keychain:**
```
Service: com.dragpass.keeper
Items:
- server_public_key_v{N} (DragPassServerPublicKeyVersionedPrefix)
- server_public_key_set (DragPassServerPublicKeySetRecord) - Installed root-signed key set
- server_public_key_active_version (DragPassServerPublicKeyActiveVersion) - Legacy, neither read nor written
- keeper_private_key (DragPassKeeperPrivateKey)
- keeper_public_key (DragPassKeeperPublicKey)
- pending_keeper_private_key (PendingDragPassKeeperPrivateKey) - Temporary during signup
- pending_keeper_public_key (PendingDragPassKeeperPublicKey) - Temporary during signup
- device_key (DeviceKey)
- session_code (SessionCode)
```

**Linux Secret Service:**
```
Collection: default keyring
Schema: com.dragpass.keeper
Items:
- server_public_key_v{N} (DragPassServerPublicKeyVersionedPrefix)
- server_public_key_set (DragPassServerPublicKeySetRecord) - Installed root-signed key set
- server_public_key_active_version (DragPassServerPublicKeyActiveVersion) - Legacy, neither read nor written
- keeper_private_key (DragPassKeeperPrivateKey)
- keeper_public_key (DragPassKeeperPublicKey)
- pending_keeper_private_key (PendingDragPassKeeperPrivateKey) - Temporary during signup
- pending_keeper_public_key (PendingDragPassKeeperPublicKey) - Temporary during signup
- device_key (DeviceKey)
- session_code (SessionCode)
```

**Windows Credential Manager:**
```
Target Prefix: com.dragpass.keeper
Credentials:
- server_public_key_v{N} (DragPassServerPublicKeyVersionedPrefix)
- server_public_key_set (DragPassServerPublicKeySetRecord) - Installed root-signed key set
- server_public_key_active_version (DragPassServerPublicKeyActiveVersion) - Legacy, neither read nor written
- keeper_private_key (DragPassKeeperPrivateKey)
- keeper_public_key (DragPassKeeperPublicKey)
- pending_keeper_private_key (PendingDragPassKeeperPrivateKey) - Temporary during signup
- pending_keeper_public_key (PendingDragPassKeeperPublicKey) - Temporary during signup
- device_key (DeviceKey)
- session_code (SessionCode)
```

**補足:**
- 保留中の鍵は、永続ストレージへの昇格後に自動的に削除されます
- 保留中の鍵は、サインアップ失敗時（例: 409 Conflict エラー）に孤立した鍵が残るのを防ぎます

## テストモード（KEEPER_E2E_MODE）

ユーザーの実際の OS Keychain に触れずにサインアップ／ログインの全フローを実行する
エンドツーエンドテストのために、Keeper を `keeper_e2e` タグ付きでビルドし
（`make build-e2e-macos-arm64` が `dragpass-keeper-e2e-macos-arm64` を作ります）、
そのプロセスを起動する環境で `KEEPER_E2E_MODE=1` を設定してください。有効にすると
次のように動作します。

- `configureE2E`（`e2e_mode.go`）が `github.com/zalando/go-keyring` の `keyring.MockInit()` を呼び出します
- すべての `keyring.Set/Get/Delete` 操作は、プロセスローカルのインメモリマップへ送られます
- `EnsureServerPublicKey` はハードコードされたサーバー公開鍵をモックに書き込みます
- OS Keychain の読み書きは一切行われません
- プロセス終了時にすべての鍵がクリアされます（テストの完全な分離）

起動時に stderr へ `KEEPER_E2E_MODE=1: using in-memory keyring (no OS Keychain access)`
とログ出力されるため、本番環境での誤った有効化を見つけやすくなっています。

**リリースビルドにはテストモードがありません。** モックキーリング、キーリング
ファイルミラー、クリップボード切り替え、テスト専用の `clipboard_get_last_hash`
アクションは `keeper_e2e` タグ付きのときだけコンパイルされ、どのリリースターゲットも
このタグを使いません。E2E ハーネスが使う二つの信頼の上書き、
`DRAGPASS_KEEPER_DEV_APP_ORIGIN`（ローカル App 開発サーバー用の追加 App origin）と
`KEEPER_ROOT_PUBLIC_KEY_BASE64`（`-ldflags` で埋め込んだルート鍵がないときのテスト用
ルート鍵）も、タグ付きビルドだけが読みます。リリースバイナリは `KEEPER_E2E_*`、
`DRAGPASS_KEEPER_DEV_*`、`KEEPER_ROOT_PUBLIC_KEY_*` 変数が一つでも設定されていると
起動時に終了するため、テストがリリースバイナリを拾っても実際の Keychain には
進まず、環境変数でリリース Keeper の信頼範囲を広げることもできません。ルート鍵を
埋め込んでいないビルドは `refresh_server_keys` の要求をすべて拒否し、サーバー鍵を
検証なしで設定するのはタグ付きビルドだけです。`make check-release-no-e2e BIN=<binary>
ROOT_PUBLIC_KEY_PEM_BASE64=<base64 PEM>` は `mls` タグなしのバイナリ、このタグや
`keeper_killseam` 付きでビルドされたバイナリ、そのルート鍵を持たないバイナリを拒否し、
`make check-release-package PKG=<package>` は `.pkg`、`.deb`、Homebrew `.tar.gz` の中の
バイナリに同じ検査を実行します。すべての配布経路（Makefile のパッケージターゲット、
`release-build.yml`、GoReleaser の Homebrew ビルド）はこの一つの変数（GitHub Actions では
同名のリポジトリ変数）からルート鍵を埋め込み、配布物にこの検査を実行します。既定の鍵はなく、
変数がなければリリースは失敗します。`scripts/release-probe.sh` は起動時の拒否を確認します。`make test-e2e-tag` はタグ付きでテストを実行します。

### KEEPER_E2E_KEYRING_FILE（複数プロセス間でのキーリング共有）

`KEEPER_E2E_MODE=1` 単体では、プロセスローカルのインメモリマップが使われます。拡張機能の
popup と service worker（SW）がそれぞれ `connectNative` で独自の Keeper プロセスを
起動すると、別々のモックキーリングを持つことになります。サインアップは popup 側の
Keeper に鍵ペアを永続化しますが、SW 側の Keeper は空のキーリングしか見えず、
"secret not found" で ADMIN_CREATE_ORG に失敗します。

`KEEPER_E2E_MODE=1` に *加えて* `KEEPER_E2E_KEYRING_FILE=/path/to/keyring.json` を
設定すると、すべての Set/Get/Delete を JSON ファイル
（`internal/keystore/keychain/file_mirror.go`）へミラーリングします。同じファイルパスを共有する
すべての Keeper プロセスが、同一のキーリングエントリを参照できるようになります。
ファイルは起動時にモックマップへ読み込まれ、Set/Delete のたびに書き戻されます。

このフラグはオプトインであり、モックプロバイダーが有効なときにのみ意味を持ちます。
リリースビルドにはファイルミラーがありません。自動化フィクスチャは
`user-data-dir/e2e-keyring.json` の下にテストごとのパスを生成するため、テスト実行同士が
互いに分離されます。

### KEEPER_E2E_OS_CLIPBOARD（実 OS クリップボード、録画専用）

`KEEPER_E2E_MODE=1` は `MemoryClipboard` を差し込むため、decrypt-to-clipboard の
平文は OS のペーストボードに届かず、ページの
`navigator.clipboard.readText()` は何も読み取れません。

`KEEPER_E2E_MODE=1` に *加えて* `KEEPER_E2E_OS_CLIPBOARD=1` を設定すると、e2e
モードのその他（モックキーリング、キーリングファイルのミラーリング）はそのままに、
sink だけを実 OS クリップボードへ戻します。

想定される唯一の呼び出し元は、マーケティング用ヒーローレコーダー（`dragpass`
リポジトリの `tests/e2e-extension/recordings/record-hero.ts`）です。実際の復号
経路を録画する際、content script が復元した平文をその場に貼り戻すには本物の
クリップボード読み取りが必要になります。それ以外では設定しないでください。この
フラグを有効にした e2e 実行は、復号された平文をマシンのペーストボードに書き込みます。

トレードオフ: `clipboard_get_last_hash` は `MemoryClipboard` を必要とするため、
このフラグが有効な間は `ErrCodeUnsupported` を返します。
`KEEPER_GET_CLIPBOARD_HASH_E2E` で検証するスペックは、フラグなし（既定）で
実行してください。

起動時に stderr へ `KEEPER_E2E_OS_CLIPBOARD=1: using the real OS clipboard
(recording opt-in; clipboard_get_last_hash unavailable)` を出力します。

**`keeper_e2e` ビルドで `KEEPER_E2E_MODE=1` でなければ無視されます。** リリース
ビルドは他の `KEEPER_E2E_*` 変数と同様に起動時に拒否します。

## 本番クリップボードスモークテスト（DRAGPASS_KEEPER_CLIPBOARD_E2E）

`internal/keystore/clipboard` には、実際の OS クリップボードバックエンド
（`golang.design/x/clipboard`）を実行するオプトインのスモーク／e2e スイートが含まれています。
これは **デフォルトで無効** になっているため、`go test ./...` が開発者のクリップボードに
触れることはありません。

実行するには次のようにします。

```bash
make test-clipboard-e2e
# equivalent to:
DRAGPASS_KEEPER_CLIPBOARD_E2E=1 \
  go test ./internal/keystore/clipboard -count=1 -run ProductionSmoke -v
```

検証内容:

- `OSClipboard.Write` が実際にセンチネル文字列を OS クリップボードへ書き込むこと。
- TTL の失効によってセンチネルがクリアされること（ベストエフォート、`compare-then-clear`）。
- TTL の失効が、TTL ウィンドウ中にユーザーがコピーした値を上書きしないこと
  — `production.go` の SHA-256 による compare-and-clear 不変条件です。

クリーンアップでは、テスト開始時に読み取ったクリップボードの内容を復元するため、
クリーンな実行ではシステムのクリップボードはそのまま残ります。このスイートは
OS 固有のローカルチェックと OS ごとの CI スモークジョブを想定したものであり、
デフォルトのテストジョブではありません。
