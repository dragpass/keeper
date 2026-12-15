// Package anchor — The Root public key embedded in Keeper and verification
// utilities.
//
// **Trust model**: the Root public key is embedded in the Keeper binary at
// build time. The root private key signs each published server key set as a
// whole: its sequence, its active version and, per key, the version, the
// SHA-256 of the public key PEM and the validity window. The set is delivered
// via the `GET /api/v1/system/server-keys` response; Keeper verifies the
// signature with the Root public key before it installs the set in the
// Keychain.
//
// **Embedding methods**:
//   - Production: at build time inject
//     `-ldflags "-X github.com/.../keystore/anchor.rootPublicKeyPEMBase64=<base64>"`
//   - Tests: a keeper_e2e build falls back to the
//     `KEEPER_ROOT_PUBLIC_KEY_BASE64` env var (root_pubkey_e2e.go); a release
//     build never reads it and refuses to start when it is set (main).
//     `make test-release-root` links a per-run throwaway root through the
//     -ldflags slot to test the release path.
//   - If both are empty, a release build refuses every refresh_server_keys
//     request and keeps the keys it already holds. Only a keeper_e2e build
//     installs a set unverified (UnverifiedServerKeysAllowed), so a test stack
//     can run without a root key.
//
// **Fingerprint format**: `"sha256:" + hex(sha256(pemBytes))`. The server
// hashes the same input with the same function — any format drift causes a
// silent reject.
//
// **Payload format**: BuildServerKeySetPayload (server_key_set.go), byte for
// byte the payload ariadne's rootsig.SetPayload builds; both pin one test
// vector.
//
// Callers: handlers/refresh_server_keys.go.
package anchor

import (
	stdcrypto "crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	keepercrypto "github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/golang-jwt/jwt/v4"
)

// rootPublicKeyPEMBase64 is the Base64 of the Root pubkey PEM injected at
// build time via -ldflags. If empty, a keeper_e2e build falls back to an env
// var (rootPublicKeyOverride). If that is also empty, no root key: see
// UnverifiedServerKeysAllowed.
//
// **ldflags injection path**:
//
//	-X github.com/dragpass/keeper/internal/keystore/anchor.rootPublicKeyPEMBase64=<base64>
var rootPublicKeyPEMBase64 string

// ErrRootKeyNotConfigured is returned when the Root public key is not
// embedded.
var ErrRootKeyNotConfigured = errors.New("root server public key not configured (built without -ldflags)")

// RootPublicKeyPEM returns the Root pubkey PEM string, the embedded key
// first. If neither is set, returns an empty string
// (the caller branches).
func RootPublicKeyPEM() (string, error) {
	source := rootPublicKeyPEMBase64
	if source == "" {
		source = rootPublicKeyOverride()
	}
	if source == "" {
		return "", nil
	}
	pemBytes, err := base64.StdEncoding.DecodeString(source)
	if err != nil {
		return "", fmt.Errorf("decode root pubkey base64: %w", err)
	}
	return string(pemBytes), nil
}

// ComputeRootKeyFingerprint returns the fingerprint of the embedded Root
// pubkey. Same algorithm as the server-side hash.ComputeRootKeyFingerprint:
//
//	"sha256:" + hex(sha256(pem_bytes))
//
// If the Root is not embedded, returns ErrRootKeyNotConfigured.
func ComputeRootKeyFingerprint() (string, error) {
	pem, err := RootPublicKeyPEM()
	if err != nil {
		return "", err
	}
	if pem == "" {
		return "", ErrRootKeyNotConfigured
	}
	h := sha256.Sum256([]byte(pem))
	return "sha256:" + hex.EncodeToString(h[:]), nil
}

// VerifyServerKeyRootSignature verifies the root signature of a served
// server key set with the embedded Root pubkey.
//
// payload is produced via `BuildServerKeySetPayload(set)`. signature is
// RSA-PSS SHA-256.
//
// If the Root is not embedded, returns ErrRootKeyNotConfigured — the caller
// branches into RootMissing mode.
func VerifyServerKeyRootSignature(payload []byte, signature []byte) error {
	pem, err := RootPublicKeyPEM()
	if err != nil {
		return err
	}
	if pem == "" {
		return ErrRootKeyNotConfigured
	}
	pubKey, err := jwt.ParseRSAPublicKeyFromPEM([]byte(pem))
	if err != nil {
		return fmt.Errorf("parse root public key PEM: %w", err)
	}
	hashed := sha256.Sum256(payload)
	if err := rsa.VerifyPSS(pubKey, stdcrypto.SHA256, hashed[:], signature, keepercrypto.RSAPSSOptions()); err != nil {
		return fmt.Errorf("root signature verification failed: %w", err)
	}
	return nil
}
