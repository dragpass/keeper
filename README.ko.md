# DragPass Keeper

[DragPass Chrome Extension](https://chromewebstore.google.com/detail/blindfold/cmgjlocmnppfpknaipdfodjhbplnhimk?hl=ko&utm_source=ext_sidebar)(**v1.0.2**)을 위한 오픈소스 네이티브 키 보관 헬퍼입니다. RSA / AES 암호 연산을 수행하고 개인키 자료를 보관해, 개인키가 브라우저 안으로 들어오지 않도록 합니다. 소스가 공개되어 있어 키 처리 방식을 직접 검토할 수 있습니다.

<sub>[English](README.md) | 한국어 | [日本語](README.ja.md)</sub>

라이선스는 [Apache-2.0](LICENSE)입니다.

헬퍼는 기기 키를 OS 기본 암호화 저장소에 안전하게 보관합니다.

- **macOS**: Keychain
- **Linux**: Secret Service API (GNOME Keyring / KDE Wallet)
- **Windows**: Credential Manager

## Download

최신 릴리스는 [Releases page](https://github.com/dragpass/keeper/releases)에서 내려받을 수 있습니다.

### Available Packages

- **macOS**:
  - `dragpass-keeper-macos-x86_64.pkg` (Intel)
  - `dragpass-keeper-macos-arm64.pkg` (Apple Silicon)
- **Linux**:
  - `dragpass-keeper-linux-x86_64.deb` (x86_64/amd64)
  - `dragpass-keeper-linux-arm64.deb` (ARM64)
  - glibc 2.31 이상이 필요합니다. Ubuntu 20.04, Debian 11 또는 그 이후 릴리스에서 동작합니다.
- **Windows**: `dragpass-keeper.exe` (x64 installer)

## 다운로드 검증

모든 릴리스는 `SHA256SUMS`, `dragpass-keeper.spdx.json`, GitHub Artifact
Attestation을 제공합니다. 이를 통해 패키지가 공개 Keeper 저장소의 태그 소스와
빌드 워크플로에서 생성됐는지, 어떤 의존성을 포함하는지 검증할 수 있습니다.

### 1. SHA-256 검증

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

### 2. 빌드 출처 검증

GitHub CLI가 설치된 환경에서 실행합니다.

```bash
gh attestation verify dragpass-keeper.exe --repo dragpass/keeper \
  --signer-workflow dragpass/keeper/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z --deny-self-hosted-runners
gh attestation verify dragpass-keeper.exe --repo dragpass/keeper \
  --predicate-type https://spdx.dev/Document/v2.3 \
  --signer-workflow dragpass/keeper/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z --deny-self-hosted-runners
```

macOS나 Linux에서는 파일명을 내려받은 패키지명으로 바꿉니다. 오프라인 검증이
필요하면 온라인 상태에서 GitHub trusted root를 저장하고, 릴리스의 해당 provenance
bundle을 함께 보관합니다.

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

릴리스의 `dragpass-keeper.spdx.json`은 태그 소스에서 생성한 SPDX JSON SBOM이며,
별도의 SBOM attestation으로 각 릴리스 산출물에 연결됩니다.

### 3. 선택적 GPG 검증

Keeper GPG 서명 secret이 설정된 릴리스는 최종 `SHA256SUMS`를 제외한 릴리스
산출물에 detached `.sig` 파일도 제공합니다.

#### 공개키 가져오기

```bash
# Download and import the public key
curl https://raw.githubusercontent.com/dragpass/keeper/main/GPG_PUBLIC_KEY.asc | gpg --import
```

또는 [GPG_PUBLIC_KEY.asc](GPG_PUBLIC_KEY.asc)에서 직접 가져올 수도 있습니다.

**Key Fingerprint**: `66DF 4017 8A5F 6F66 EAAF 318A 3FC4 1856 9192 8FDC`

#### 서명 검증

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

다음과 같은 출력이 표시되어야 합니다.
```
gpg: Good signature from "JinHyeok Hong <vjinhyeokv@gmail.com>" [ultimate]
```

## Installation Output

### macOS

`.pkg` 파일을 설치하면 다음 파일들이 생성됩니다.

- `/Library/Application Support/DragPass/dragpass-keeper` - Main executable
- `/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.dragpass.keeper.json` - Chrome Native Messaging manifest

**Key Storage**: macOS Keychain

### Linux

`.deb` 파일을 설치하면 다음 파일들이 생성됩니다.

- `/opt/dragpass/dragpass-keeper` - Main executable
- `/etc/opt/chrome/native-messaging-hosts/com.dragpass.keeper.json` - Chrome manifest
- `/etc/chromium/native-messaging-hosts/com.dragpass.keeper.json` - Chromium manifest

**Key Storage**: Secret Service API (GNOME Keyring / KDE Wallet)

### Windows

`.exe` 설치 프로그램을 실행하면 다음 파일들이 생성됩니다.

**64-bit System:**
- `C:\Program Files\DragPass\`
  - `dragpass-keeper.exe` - Main executable
  - `com.dragpass.keeper.json` - Chrome Native Messaging manifest
  - `unins000.exe` - Uninstaller
  - `unins000.dat` - Uninstaller data

**32-bit System:**
- `C:\Program Files (x86)\DragPass\`
  - `dragpass-keeper.exe` - Main executable
  - `com.dragpass.keeper.json` - Chrome Native Messaging manifest
  - `unins000.exe` - Uninstaller
  - `unins000.dat` - Uninstaller data

**Key Storage**: Windows Credential Manager

## API Reference

DragPass Keeper는 Native Messaging 프로토콜을 통해 Chrome 확장과 통신합니다. 모든 메시지는 타입 안전성과 확장성을 높이기 위해 **envelope 패턴**을 사용합니다.

### Message Format

**Request (Envelope Pattern):**
```json
{
  "action": "action_name",
  "payload": {
    // action-specific fields
  }
}
```

**Success Response:**
```json
{
  "success": true,
  "data": {
    // action-specific response data
  }
}
```

**Error Response:**
```json
{
  "success": false,
  "error": "error message"
}
```

---

### Health Check

#### `ping` - Health Check

DragPass Keeper가 실행 중이며 정상적으로 응답하는지 확인합니다.

**Request:**
```json
{
  "action": "ping"
}
```

**Response:**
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

### Device Key Management

#### `device_key_status` - Device Key Status

기기 암호화 키가 저장돼 있는지 알려줍니다. 키 바이트는 돌려주지 않습니다.

**Request:**
```json
{
  "action": "device_key_status"
}
```

**Response:**
```json
{
  "success": true,
  "data": {
    "present": true
  }
}
```

---

#### `device_key_ensure` - Ensure Device Key

저장된 키가 없으면 Keeper 안에서 32바이트 무작위 기기 키를 만들어 저장합니다. 이미 있으면 `created` 가 `false` 입니다. 여러 번 불러도 결과가 같고, 키 바이트는 돌려주지 않습니다.

**Request:**
```json
{
  "action": "device_key_ensure"
}
```

**Response:**
```json
{
  "success": true,
  "data": {
    "created": true
  }
}
```

---

#### `deletedevicekey` - Delete Device Key

키스토어에서 기기 암호화 키를 삭제합니다.

**Request:**
```json
{
  "action": "deletedevicekey"
}
```

**Response:**
```json
{
  "success": true
}
```

---

#### `reset_device_identity` - Reset Device Identity

서버에서 계정이나 DB가 초기화된 뒤, 사용자가 이 기기로 다시 가입할 수 있도록
기기에 남은 계정 관련 키 자료를 모두 지웁니다. 활성 키페어, 대기 키페어, 세션
코드, 디바이스 키, 기기 id, 계정 바인딩을 삭제합니다. `server_public_key`는 계정과 무관한 신뢰 앵커라
그대로 둡니다. 멱등이라 지울 게 없어도 성공하며, 키 자료는 반환하지 않고 삭제된
슬롯 이름만 돌려줍니다.

**Request:**
```json
{
  "action": "reset_device_identity"
}
```

**Response:**
```json
{
  "success": true,
  "data": {
    "cleared": ["keeper_private_key", "keeper_public_key", "session_code", "device_key"]
  }
}
```

---

#### `device_id_ensure` - Ensure Device ID

이 기기의 기기 id 를 돌려줍니다 (0.0.58). 첫 호출에서 정합니다. 저장된 id 가 있으면 그것을, 없으면 기존 MLS leaf 기록의 기기 id 를, 그것도 없으면 `candidate_device_id` 를, 셋 다 없으면 새 UUID 를 씁니다. 저장된 id 는 바뀌지 않고 `reset_device_identity` 만 지웁니다. 비밀이 아닙니다.

**Request:**
```json
{
  "action": "device_id_ensure",
  "payload": { "candidate_device_id": "33333333-3333-4333-8333-333333333333" }
}
```

**Response:**
```json
{
  "success": true,
  "data": { "device_id": "33333333-3333-4333-8333-333333333333", "source": "candidate" }
}
```

---

#### `account_binding_set` - Set Account Binding

App 이 이 기기에서 로그인한 계정을 기록합니다 (0.0.58). Extension 이 스스로 로그인할 때 씁니다. 활성 계정 키가 있어야 합니다. 기록이 바뀔 때마다 `generation` 이 오르고, App 이 로그인·가입·복구 직후 보내는 `"renew": true` 요청에서도 오릅니다. `renew` 가 없는 요청 (복원한 세션) 은 로그아웃 상태의 바인딩을 그대로 두고, 로그인만 그 표시를 지웁니다. 신원이 아니라 힌트이고, 로그인 판정은 서버와 활성 계정 키가 합니다.

**Request:**
```json
{
  "action": "account_binding_set",
  "payload": { "account_id": "11111111-1111-4111-8111-111111111111", "alias": "alice" }
}
```

**Response:**
```json
{
  "success": true,
  "data": { "changed": true, "generation": 1 }
}
```

---

#### `device_account_status` - Device Account Status

기기 id, 계정 바인딩, 활성 계정 키 지문, 기기 master 보관 여부를 알려 줍니다 (0.0.58). 읽기 전용이고 키 자료는 돌려주지 않습니다.

**Request:**
```json
{
  "action": "device_account_status"
}
```

**Response:**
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

#### `device_signout` - Sign Out This Device

기기 master 를 지우고 바인딩을 로그아웃 상태로 표시합니다 (0.0.58). 계정 키, 디바이스 키, 요청 서명 키, MLS leaf 는 남으므로 App 에서 비밀번호로 로그인하면 기기가 복원됩니다. 멱등입니다.

**Request:**
```json
{
  "action": "device_signout"
}
```

**Response:**
```json
{
  "success": true,
  "data": { "device_master_removed": true, "closed_group_sessions": 0, "generation": 2 }
}
```

---

#### `account_binding_signout` - Mark The Binding Signed Out

계정 바인딩만 로그아웃 상태로 표시하고 generation 을 올립니다 (0.0.58). 실행한 기기에서의 "모든 기기에서 로그아웃" 입니다. App 에서 다시 로그인할 때까지 Extension 이 스스로 로그인하지 않습니다. 기기 master, 계정 키, 디바이스 키, 요청 서명 키, MLS leaf 는 남습니다. 멱등입니다.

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

#### `personal_dek_adopt` - Adopt the Extension's Device Master Copy

확장이 따로 갖고 있던 기기 master(device-wrapped 개인 DEK) 사본을 Keeper 슬롯으로 옮깁니다 (0.0.58). keychain 프로세스 락을 한 번 잡은 채로, 로그아웃 상태가 아니고 슬롯이 비어 있으며 사본이 저장된 디바이스 키로 열릴 때만 씁니다. 그렇지 않으면 `adopted` 가 false 이고 `reason` 은 `signed_out` 또는 `slot_occupied` 입니다. 열리지 않는 사본은 `crypto_failure` 입니다. 호출자가 보낸 wrap 을 슬롯에 저장하는 유일한 액션이며 Native Messaging 에서만 받습니다.

**Request:**
```json
{
  "action": "personal_dek_adopt",
  "payload": { "device_wrapped_dek_b64": "<Base64 iv(12) || ciphertext || tag, 60 bytes>" }
}
```

**Response:**
```json
{
  "success": true,
  "data": { "adopted": false, "reason": "slot_occupied" }
}
```

---

### Keypair Management

#### `generatekeypair` - Generate RSA Keypair

헬퍼용 RSA-2048 키쌍을 새로 생성합니다. 서버 서명 검증이 필요합니다.

**Request:**
```json
{
  "action": "generatekeypair",
  "payload": {
    "challenge_token": "server_provided_challenge_token",
    "signature": "base64_server_signature"
  }
}
```

**Response:**
```json
{
  "success": true,
  "data": {
    "publickey": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
  }
}
```

**Notes:**
- 서버 공개키로 서명을 검증합니다
- 새 키쌍을 생성하기 전에 기존 세션 코드와 키쌍을 삭제합니다
- 개인키와 공개키를 모두 OS 키스토어에 저장합니다

---

#### `getpublickey` - Get Helper Public Key

헬퍼의 공개키를 가져옵니다.

**Request:**
```json
{
  "action": "getpublickey"
}
```

**Response:**
```json
{
  "success": true,
  "data": {
    "publickey": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
  }
}
```

---

#### `getserverpubkey` - Get Server Public Key

OS 키스토어에 저장된 서버 공개키를 가져옵니다.

**Request:**
```json
{
  "action": "getserverpubkey"
}
```

**Response:**
```json
{
  "success": true,
  "data": {
    "publickey": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
  }
}
```

**Notes:**
- 서버 공개키는 바이너리에 하드코딩되어 있으며 최초 실행 시 초기화됩니다
- 이 키는 서버가 보낸 서명을 검증하는 데 사용됩니다
- 이후 조회를 위해 OS 기본 키스토어에 저장됩니다

---

### Session Code Management

#### `savesessioncode` - Save Encrypted Session Code

대기 중인 키쌍을 영구 저장소로 승격하고 세션 코드를 저장합니다. 회원가입 흐름과 다른 기기 로그인 흐름 모두에서 사용됩니다.

**Request:**
```json
{
  "action": "savesessioncode",
  "payload": {
    "encrypted_session_code": "base64_encrypted_session_code",
    "signature": "base64_server_signature"
  }
}
```

**Response:**
```json
{
  "success": true,
  "data": {
    "session_code": "decrypted_session_code"
  }
}
```

**Process:**
1. 서버 공개키로 서명을 검증합니다
2. **대기 중인 키쌍을 영구 저장소로 승격합니다** (회원가입에서 생성된 키쌍이 있는 경우)
   - 회원가입 흐름: 대기 중인 키쌍 존재 → 승격
   - 다른 기기 로그인 흐름: 대기 중인 키쌍 없음 → 건너뜀
3. 헬퍼의 개인키로 세션 코드를 복호화합니다 (RSA-OAEP with SHA-256)
4. 복호화된 세션 코드를 OS 키스토어에 저장합니다
5. 복호화된 세션 코드를 반환합니다

**Notes:**
- 이 액션은 회원가입 키쌍 생명주기의 2단계 커밋(two-phase commit)을 완료합니다
- 회원가입 흐름과 다른 기기 로그인 흐름 모두에서 안전합니다

---

### Signup Flow

#### `signalias` - Sign User Alias

키쌍을 생성하고 사용자 별칭(alias)에 서명합니다. 회원가입 시 사용됩니다. 회원가입이 실패했을 때 고아 키가 남지 않도록 **대기 저장소(pending storage)**를 사용합니다.

**Request:**
```json
{
  "action": "signalias",
  "payload": {
    "alias": "user_alias"
  }
}
```

**Response:**
```json
{
  "success": true,
  "data": {
    "signature": "base64_signature",
    "publickey": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
  }
}
```

**Process:**
1. 기기가 이미 등록되어 있는지 확인합니다 (키쌍 + 세션 코드 존재 여부)
2. 새 RSA-2048 키쌍을 생성합니다
3. 키쌍을 **대기 저장소**에 저장합니다 (아직 영구 저장 아님)
4. 대기 중인 개인키로 별칭에 서명합니다 (RSA PKCS#1 v1.5 with SHA-256)
5. 서명과 대기 중인 공개키를 반환합니다

**Notes:**
- 키쌍은 대기 저장소에 저장되며, `savesessioncode`에 의해 영구 저장소로 승격됩니다
- 회원가입이 실패하면 (예: 409 Conflict) 재시도 시 대기 중인 키쌍을 안전하게 덮어쓸 수 있습니다
- 이를 통해 회원가입 실패 시 OS 키스토어에 고아 키쌍이 남는 것을 방지합니다

---

### Login Flow

#### `signaliaswithtimestamp` - Sign Alias with Timestamp

현재 타임스탬프와 함께 사용자 별칭에 서명합니다. 로그인 인증에 사용됩니다.

**Request:**
```json
{
  "action": "signaliaswithtimestamp",
  "payload": {
    "alias": "user_alias"
  }
}
```

**Response:**
```json
{
  "success": true,
  "data": {
    "signature": "base64_signature",
    "timestamp": 1234567890
  }
}
```

**Process:**
1. 현재 Unix 타임스탬프를 생성합니다
2. 페이로드를 만듭니다: `"alias:timestamp"`
3. 헬퍼의 개인키로 페이로드에 서명합니다
4. 서명과 타임스탬프를 반환합니다

---

#### `signchallengetoken` - Sign Challenge Token

챌린지 토큰을 검증하고 서명합니다. 로그인 검증에 사용됩니다.

**Request:**
```json
{
  "action": "signchallengetoken",
  "payload": {
    "challenge_token": "server_challenge_token",
    "signature": "base64_server_signature"
  }
}
```

**Response:**
```json
{
  "success": true,
  "data": {
    "signature": "base64_helper_signature"
  }
}
```

**Process:**
1. 서버 공개키로 챌린지 토큰에 대한 서버 서명을 검증합니다
2. 헬퍼의 개인키로 챌린지 토큰에 서명합니다
3. 헬퍼의 서명을 반환합니다

---

### Key Formats
- **RSA Key Size**: 2048 bits
- **Private Key Format**: PKCS#8 PEM
- **Public Key Format**: PKIX PEM

### Algorithms
- **Signature Algorithm**: RSA PKCS#1 v1.5 with SHA-256
- **Encryption Algorithm**: RSA-OAEP with SHA-256
- **Hash Function**: SHA-256

### Key Storage Locations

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

**Notes:**
- 대기 중인 키는 영구 저장소로 승격된 뒤 자동으로 삭제됩니다
- 대기 중인 키는 회원가입 실패 시 (예: 409 Conflict 오류) 고아 키가 남는 것을 방지합니다

## Test Mode (KEEPER_E2E_MODE)

사용자의 실제 OS Keychain을 건드리지 않고 회원가입/로그인 전체 흐름을 검증해야
하는 종단간 테스트를 위해, Keeper를 `keeper_e2e` 태그로 빌드하고
(`make build-e2e-macos-arm64`가 `dragpass-keeper-e2e-macos-arm64`를 만듭니다)
그 프로세스를 실행하는 환경에서 `KEEPER_E2E_MODE=1`을 설정합니다. 이 모드가
활성화되면 다음과 같이 동작합니다.

- `configureE2E`(`e2e_mode.go`)가 `github.com/zalando/go-keyring`의 `keyring.MockInit()`을 호출합니다
- 모든 `keyring.Set/Get/Delete` 연산이 프로세스 로컬 인메모리 맵으로 향합니다
- `EnsureServerPublicKey`가 하드코딩된 서버 공개키를 mock에 기록합니다
- OS Keychain은 읽거나 쓰지 않습니다
- 프로세스가 종료되면 모든 키가 지워집니다 (완벽한 테스트 격리)

시작 시 stderr에 `KEEPER_E2E_MODE=1: using in-memory keyring (no OS Keychain access)`
를 기록하므로, 운영 환경에서 실수로 활성화된 경우 쉽게 찾아낼 수 있습니다.

**릴리스 빌드에는 테스트 모드가 없습니다.** mock 키링, 키링 파일 미러, 클립보드
전환, 테스트 전용 `clipboard_get_last_hash` 액션은 `keeper_e2e` 태그가 있을 때만
컴파일되며, 어떤 릴리스 타깃도 이 태그를 쓰지 않습니다. E2E 하네스가 쓰는 두 신뢰 재정의,
`DRAGPASS_KEEPER_DEV_APP_ORIGIN`(로컬 App 개발 서버용 추가 App origin)과
`KEEPER_ROOT_PUBLIC_KEY_BASE64`(`-ldflags`로 내장한 루트 키가 없을 때 쓰는 테스트
루트 키)도 태그 빌드만 읽습니다. 릴리스 바이너리는 `KEEPER_E2E_*`,
`DRAGPASS_KEEPER_DEV_*`, `KEEPER_ROOT_PUBLIC_KEY_*` 변수가 하나라도 설정되어 있으면
시작 단계에서 종료하므로, 테스트가 릴리스 바이너리를 잡더라도 실제 Keychain으로
넘어가지 않고, 환경 변수로 릴리스 Keeper의 신뢰 범위를 넓힐 수도 없습니다.
루트 키를 내장하지 않은 빌드는 `refresh_server_keys` 요청을 모두 거부하며, 서버 키를
검증 없이 설치하는 것은 태그 빌드뿐입니다. `make check-release-no-e2e BIN=<binary>
ROOT_PUBLIC_KEY_PEM_BASE64=<base64 PEM>`는 `mls` 태그 없이 빌드된 바이너리, 이 태그나
`keeper_killseam`으로 빌드된 바이너리, 그 루트 키를 담지 않은 바이너리를 거부하고,
`make check-release-package PKG=<package>`는 `.pkg`, `.deb`, Homebrew `.tar.gz` 안의
바이너리에 같은 검사를 실행합니다. 모든 배포 경로(Makefile 패키지 타깃, `release-build.yml`,
GoReleaser Homebrew 빌드)는 이 변수 하나(GitHub Actions에서는 같은 이름의 저장소 변수)에서
루트 키를 내장하고, 배포하는 결과물에 이 검사를 실행합니다. 기본 키는 없으며 변수가 없으면
릴리스가 실패합니다. `scripts/release-probe.sh`는 시작 거부를 확인합니다. `make test-e2e-tag`는 태그를 붙여 테스트를 실행합니다.

### KEEPER_E2E_KEYRING_FILE (multi-process keyring sharing)

`KEEPER_E2E_MODE=1`만 설정하면 프로세스 로컬 인메모리 맵을 사용합니다. 확장의
popup과 서비스 워커(SW)가 각각 `connectNative`로 자신만의 Keeper 프로세스를
띄우면 서로 다른 mock 키링을 갖게 됩니다. 회원가입이 popup의 Keeper에는 키쌍을
저장하지만, SW의 Keeper는 빈 키링을 보게 되어 "secret not found"로
ADMIN_CREATE_ORG에 실패합니다.

`KEEPER_E2E_MODE=1`에 *더해서* `KEEPER_E2E_KEYRING_FILE=/path/to/keyring.json`을
설정하면 모든 Set/Get/Delete를 JSON 파일
(`internal/keystore/keychain/file_mirror.go`)에 미러링합니다. 이제 같은 파일 경로를 공유하는
모든 Keeper 프로세스가 동일한 키링 항목을 보게 됩니다. 파일은 시작 시 mock 맵에
로드되고, Set/Delete가 일어날 때마다 다시 기록됩니다.

이 플래그는 opt-in 방식이며 mock 프로바이더가 활성화된 경우에만 의미가 있습니다.
릴리스 빌드에는 파일 미러가 없습니다. 자동화 픽스처는
`user-data-dir/e2e-keyring.json` 아래에 테스트별 경로를 생성하므로 각 테스트
실행이 서로 격리됩니다.

### KEEPER_E2E_OS_CLIPBOARD (실제 OS 클립보드, 녹화 전용)

`KEEPER_E2E_MODE=1`은 `MemoryClipboard`를 끼워 넣으므로 decrypt-to-clipboard
평문이 OS 페이스트보드에 도달하지 않고, 페이지의
`navigator.clipboard.readText()`는 아무것도 읽지 못합니다.

`KEEPER_E2E_MODE=1`에 *더해서* `KEEPER_E2E_OS_CLIPBOARD=1`을 설정하면 e2e
모드의 나머지(mock 키링, 키링 파일 미러링)는 그대로 두고 sink만 실제 OS
클립보드로 되돌립니다.

의도된 유일한 호출자는 마케팅 히어로 레코더(`dragpass` 저장소의
`tests/e2e-extension/recordings/record-hero.ts`)입니다. 이 스크립트는 실제
복호화 경로를 녹화하는데, content script가 복구된 평문을 제자리에 붙여넣으려면
진짜 클립보드 읽기가 필요합니다. 그 외에는 설정하지 마십시오. 이 플래그를 켠
e2e 실행은 복호화된 평문을 머신 페이스트보드에 씁니다.

트레이드오프: `clipboard_get_last_hash`는 `MemoryClipboard`를 요구하므로 이
플래그가 켜져 있는 동안 `ErrCodeUnsupported`를 반환합니다.
`KEEPER_GET_CLIPBOARD_HASH_E2E`로 단언하는 스펙은 플래그 없이(기본값으로)
실행해야 합니다.

시작 시 stderr에 `KEEPER_E2E_OS_CLIPBOARD=1: using the real OS clipboard
(recording opt-in; clipboard_get_last_hash unavailable)`을 남깁니다.

**`keeper_e2e` 빌드에서 `KEEPER_E2E_MODE=1`이 아니면 무시됩니다.** 릴리스 빌드는
다른 `KEEPER_E2E_*` 변수와 마찬가지로 시작 단계에서 거부합니다.

## Production Clipboard Smoke (DRAGPASS_KEEPER_CLIPBOARD_E2E)

`internal/keystore/clipboard`에는 실제 OS 클립보드 백엔드
(`golang.design/x/clipboard`)를 검증하는 opt-in smoke/e2e 스위트가 포함되어
있습니다. 기본적으로 **비활성화**되어 있으므로 `go test ./...`는 개발자의
클립보드를 절대 건드리지 않습니다.

실행 방법:

```bash
make test-clipboard-e2e
# equivalent to:
DRAGPASS_KEEPER_CLIPBOARD_E2E=1 \
  go test ./internal/keystore/clipboard -count=1 -run ProductionSmoke -v
```

검증 항목:

- `OSClipboard.Write`가 실제로 sentinel 문자열을 OS 클립보드에 올리는지
- TTL 만료가 sentinel을 지우는지 (best-effort, `compare-then-clear`)
- TTL 만료가 TTL 구간 동안 사용자가 복사한 값을 덮어쓰지 **않는지**. `production.go`의
  SHA-256 compare-and-clear 불변식입니다

테스트 종료 시 정리 단계에서 테스트 시작 시점에 읽어둔 클립보드 내용을 복원하므로,
정상적으로 실행되면 시스템 클립보드가 그대로 유지됩니다. 이 스위트는 기본 테스트
잡이 아니라 OS별 로컬 점검과 OS별 CI smoke 잡을 위한 것입니다.
