// Package verifier validates server signatures against versioned trust keys.

package verifier

import (
	"encoding/base64"
	"fmt"
	"time"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/keychain"
)

// VerifyServerSig verifies that sigB64 is a valid signature over token using
// the server public key identified by server_key_version at time now.
// version=0 means the active version of the installed set (see
// keychain.ResolveServerPublicKey for which versions are usable when).
//
// This helper bundles four steps into a single call:
//  1. Resolve the versioned public key PEM through the installed set
//  2. Parse the PEM (RSA public key)
//  3. Base64-decode the signature
//  4. RSA-PSS verify
//
// Error message prefixes are preserved so regression guards /
// withServerKeyRefreshFallback regex / unit tests can identify them:
//   - "failed to get server public key: <inner>"
//   - "failed to parse server public key: <inner>"
//   - "failed to decode signature: <inner>"
//   - "server signature verification failed: <inner>"
//
// Wrapped via %w so errors.Is/As can inspect the inner error.
func VerifyServerSig(store keychain.SecretStore, token string, sigB64 string, serverKeyVersion uint, now time.Time) error {
	return verifyWithServerKey(store, serverKeyVersion, now, token, sigB64, (*crypto.PublicKey).Verify)
}

// VerifyLabeledServerSig is VerifyServerSig for a signature that came with an
// algorithm label. The label is compared with the scheme of the key that
// server_key_version resolved to, in the same resolution the signature is
// verified with; another one is crypto.ErrSignatureAlgorithm.
func VerifyLabeledServerSig(store keychain.SecretStore, token, sigB64 string, serverKeyVersion uint, label string, now time.Time) error {
	return verifyWithServerKey(store, serverKeyVersion, now, token, sigB64,
		func(key *crypto.PublicKey, message, signature []byte) error {
			return key.VerifyLabeled(label, message, signature)
		})
}

func verifyWithServerKey(store keychain.SecretStore, serverKeyVersion uint, now time.Time, token, sigB64 string,
	verify func(key *crypto.PublicKey, message, signature []byte) error,
) error {
	pem, err := keychain.ResolveServerPublicKey(store, serverKeyVersion, now)
	if err != nil {
		return fmt.Errorf("failed to get server public key: %w", err)
	}
	pub, err := crypto.ServerKey.ParsePublic(pem)
	if err != nil {
		return fmt.Errorf("failed to parse server public key: %w", err)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return fmt.Errorf("failed to decode signature: %w", err)
	}
	if err := verify(pub, []byte(token), sigBytes); err != nil {
		return fmt.Errorf("server signature verification failed: %w", err)
	}
	return nil
}
