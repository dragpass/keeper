// Package crypto — Crypto Service Boundary (LGPL P2).
//
// This file is a **doc-only file** with no function definitions. It serves as
// a one-page guide for both Go doc and LGPL public review, describing "where
// each crypto primitive lives and what its contract is."
//
// =====================================================================
// Crypto primitive map
// =====================================================================
//
// Each primitive lives in a small file with clear input/output/error
// conditions. Handlers (actions.go, *_actions.go) only call these and contain
// no crypto logic of their own. That is, handler == orchestration,
// primitive == this boundary.
//
// **AES-GCM** (`aes.go`)
//
//   - `SealAESGCM(random, key, plaintext, aad) (iv, ciphertext, error)`
//   - input: random source for the 12B IV (handlers pass Deps.Random()),
//     32B AES-256 key, plaintext bytes, aad (nil for none)
//   - output: IV(12B) and ciphertext_with_tag
//   - error: key length != 32 → "key must be 32 bytes (AES-256)"; IV read
//   - usage: every AES-GCM seal in Keeper (DEK wraps, drag tokens,
//     credential payloads).
//   - `OpenAESGCM(key, iv, ciphertext, aad) ([]byte, error)`
//   - error: key length / IV length / GCM auth tag (aad mismatch included)
//   - `AESGCMEncryptBase64(random, key, plaintext) (string, error)` /
//     `AESGCMDecryptBase64(key, b64) ([]byte, error)`
//   - SealAESGCM / OpenAESGCM without AAD in the Base64( IV(12B) ||
//     ciphertext_with_tag ) envelope: device-wrapped DEK, Recovery Wrap.
//
// **Asymmetric keys** (`keys.go`, `accountkeys.go`, `keypair.go`)
//
//   - `PublicKey` / `PrivateKey` — opaque keys. Handlers hold these and never
//     the algorithm's own type; this package is the only one that names an
//     asymmetric algorithm.
//   - An account has two keys with types of their own: `AccountSigningKey`
//     parses a `SigningPublicKey` / `SigningPrivateKey`, which only verify and
//     sign, and `AccountEncryptionKey` an `EncryptionPublicKey` /
//     `EncryptionPrivateKey`, which only wrap and unwrap. One cannot be passed
//     where the other is taken.
//   - Roles (`ServerKey`, `RootKey`, `ArchiveKey`,
//     `ArchiveSessionKey`): `role.ParsePublic(pem)` refuses a key whose
//     parameters the role does not accept. `ParsePublicKey(pem)` is for a
//     recipient that may be of more than one role and still refuses a key
//     below the size every role requires.
//   - `GenerateRSAKeyPair() (*KeyPair, error)`
//   - output: 2048-bit PKCS#8 key pair PEM (`KeyPair.PrivateKey`, `.PublicKey`)
//   - usage: signup, user key rotation, Recovery new key generation.
//   - `ParsePrivateKey(pem string) (*PrivateKey, error)` — archive and session
//     keys; an account's private keys are parsed with their role.
//     `PrivateKey.Wipe()` clears what Go exposes of the parsed key.
//   - `SignData(priv, data) ([]byte, error)` — RSA-PSS-SHA256 (SaltLen=Hash).
//   - `VerifySignature(pub, data, sig) error` — verify with the same algorithm.
//   - `PublicKey.VerifyLabeled(label, ...)` — for a signature that came with
//     an algorithm label: the label must be the key's own scheme, and never
//     selects one.
//   - `EncryptData(pub, plaintext) ([]byte, error)` — RSA-OAEP-SHA256.
//   - `DecryptData(priv, ciphertext) ([]byte, error)` — RSA-OAEP-SHA256.
//   - usage: Group DEK wrap/unwrap, challenge signing, Recovery signing.
//
// **Server signature verification** (`server_sig.go` + `server_key_verifier.go`)
//
//   - `VerifyServerSig(token, sigB64, version, now) error` — integrated
//     helper. PEM resolved through the installed root-signed key set +
//     parse + Base64 decode + RSA-PSS-SHA256 verification. version=0 means
//     the set's active version.
//   - `ServerKeyVerifier` interface — abstraction so that unit tests can stub
//     the verify behavior. `DefaultServerKeyVerifier` delegates in production.
//
// **Root signature verification** (`root_pubkey.go`)
//
//   - `VerifyServerKeyRootSignature(payload, sig) error` — root key verification
//     for Apocalypse scenarios. Separate from regular server operational key
//     rotation.
//   - `BuildServerKeySetPayload(set)` — the signed server key set payload
//     (input for root sig verification).
//   - `RootPublicKeyPEM()` — PEM embedded at build time via ldflags.
//
// =====================================================================
// Layered call graph
// =====================================================================
//
// handler (actions.go, *_actions.go)
//
//	↓
//
// orchestration: validation → crypto primitive → store → response envelope
//
//	↓
//	├── input validation (validation.go: requireBase64Len, etc.)
//	├── crypto primitive (aes.go / keypair.go / server_sig.go / root_pubkey.go)
//	├── storage (keychain/ → SecretStore via Deps.Store)
//	└── response envelope (errs/errs.go: errs.Response / errs.CodeResponse)
//
// Each layer is small and independent. The crypto primitive is stateless
// (no Keychain access — keys are taken as arguments). Key lookup is separated
// into the storage layer.
//
// =====================================================================
// Test policy (P2 plan §"Crypto Service Boundary")
// =====================================================================
//
// "Crypto function tests prefer real primitive round-trips over mocks."
//
// That is:
//
//   - AES-GCM: verify that seal → open round trip with the same key restores
//     the plaintext (use real crypto.aes, no mocks)
//   - RSA: actually run sign → verify or encrypt → decrypt round trip with
//     the same key pair
//   - server_sig: verify with real PEM + real signature
//   - tamper detection: flip one byte in the ciphertext or signature and
//     confirm rejection
//
// `crypto_roundtrip_test.go` locks in this policy as a worked example.
//
// Places where unit tests must use mocks:
//
//   - When handler unit tests want to stub only the verify step
//     (`AlwaysOKVerifier` / `AlwaysFailVerifier` from internal/keystore/testdouble)
//   - Regression guards for secret-exposure surfaces (`MemoryLogger`,
//     `MemorySecretStore`, also from testdouble)
//
// These two cases verify "the orchestration that calls the primitive works
// via dependency injection," not "the primitive itself."
//
// =====================================================================
// Security guarantees
// =====================================================================
//
//  1. **Fixed algorithms**: AES-256-GCM (12B random IV), RSA-PSS-SHA256
//     (SaltLength=Hash), RSA-OAEP-SHA256. No algorithm negotiation — the
//     primitive caller cannot specify parameters.
//  2. **Constant-time comparison**: signature verification uses the standard
//     crypto/rsa package, so there is no timing leak.
//  3. **Random source**: all IVs / key pairs / nonces use `crypto/rand`.
//     Handlers draw AES-GCM IVs from Deps.Random(), which is `crypto/rand`
//     in production; a deterministic reader there is test-only.
//  4. **Memory lifecycle**: raw 32B keys / PEM bytes are wiped immediately
//     after use via `zeroize` or `memguard.LockedBuffer.Destroy`. See
//     the `secure.go` header for detailed guidance.
//
// =====================================================================
// Non-goals
// =====================================================================
//
//   - Adding new algorithms (e.g. ChaCha20-Poly1305, X25519). An algorithm
//     change is a wire format change and requires a phase-level change.
//   - Bundling everything into a giant "CryptoService" object. The P2 plan
//     explicitly recommends "keeping small files/functions per feature."
//   - Generic key wrap framework. Current wrap patterns are only (a)
//     RSA-OAEP-SHA256 for Group DEK / Recovery PEM envelopes
//     (b) AES-GCM for the Recovery wrap_key envelope — further generalization
//     is over-engineering.
package crypto
