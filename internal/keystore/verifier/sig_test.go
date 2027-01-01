// Each of the 4-step verification branches is guarded independently:
//  1. success → nil
//  2. version not found → "failed to get server public key" prefix
//  3. malformed PEM → "failed to parse server public key" prefix
//  4. invalid base64 → "failed to decode signature" prefix
//  5. forged signature → "server signature verification failed" prefix
//
// Uses the keychain package's exported API + MemorySecretStore instead of the
// keystore root's `saveServerPublicKey` / `krDelete` unexported helpers, for
// test isolation.

package verifier

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"crypto"

	keepercrypto "github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// signForVerifyTest returns the Base64 of a PSS-SHA256 signature over token,
// using an arbitrary RSA priv.
func signForVerifyTest(t *testing.T, priv *rsa.PrivateKey, token string) string {
	t.Helper()
	hashed := sha256.Sum256([]byte(token))
	sig, err := rsa.SignPSS(rand.Reader, priv, crypto.SHA256, hashed[:], &rsa.PSSOptions{
		SaltLength: rsa.PSSSaltLengthEqualsHash,
		Hash:       crypto.SHA256,
	})
	if err != nil {
		t.Fatalf("SignPSS: %v", err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

// installServerKeyForTest injects a temporary server keypair into the v1 slot
// + active version pointer. Returns a MemorySecretStore the caller can pass
// straight into the verifier.
func installServerKeyForTest(t *testing.T) (*rsa.PrivateKey, keychain.SecretStore) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	store := testdouble.NewMemorySecretStore()
	if err := keychain.SaveServerPublicKeyForVersion(store, 1, string(pubPEM)); err != nil {
		t.Fatalf("SaveServerPublicKeyForVersion: %v", err)
	}
	return priv, store
}

func TestVerifyServerSig_Success(t *testing.T) {
	priv, store := installServerKeyForTest(t)
	token := "verify-test-001"
	sig := signForVerifyTest(t, priv, token)

	if err := VerifyServerSig(store, token, sig, 0, time.Now()); err != nil {
		t.Errorf("expected success with active fallback, got: %v", err)
	}
	if err := VerifyServerSig(store, token, sig, 1, time.Now()); err != nil {
		t.Errorf("expected success with explicit version=1, got: %v", err)
	}
}

func TestVerifyServerSig_VersionNotFound(t *testing.T) {
	_, store := installServerKeyForTest(t)
	priv2, _ := rsa.GenerateKey(rand.Reader, 2048) // arbitrary priv (no effect on verify)
	sig := signForVerifyTest(t, priv2, "irrelevant")

	err := VerifyServerSig(store, "irrelevant", sig, 99, time.Now()) // nonexistent version
	if err == nil {
		t.Fatal("expected error for unknown version")
	}
	if !strings.Contains(err.Error(), "failed to get server public key") {
		t.Errorf("error prefix mismatch, got: %q", err.Error())
	}
}

func TestVerifyServerSig_InvalidSigBase64(t *testing.T) {
	_, store := installServerKeyForTest(t)

	err := VerifyServerSig(store, "token", "!!!not-base64!!!", 0, time.Now())
	if err == nil {
		t.Fatal("expected error for invalid base64")
	}
	if !strings.Contains(err.Error(), "failed to decode signature") {
		t.Errorf("error prefix mismatch, got: %q", err.Error())
	}
}

func TestVerifyServerSig_BadSignature(t *testing.T) {
	_, store := installServerKeyForTest(t)

	// Sign with a different priv → verification against the registered server
	// pub must fail.
	otherPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	sig := signForVerifyTest(t, otherPriv, "token-X")

	err := VerifyServerSig(store, "token-X", sig, 0, time.Now())
	if err == nil {
		t.Fatal("expected error for forged signature")
	}
	if !strings.Contains(err.Error(), "server signature verification failed") {
		t.Errorf("error prefix mismatch, got: %q", err.Error())
	}
}

func TestVerifyServerSig_DifferentToken(t *testing.T) {
	priv, store := installServerKeyForTest(t)
	sig := signForVerifyTest(t, priv, "original-token")

	// Same priv signed, but token differs → verification fails.
	err := VerifyServerSig(store, "modified-token", sig, 0, time.Now())
	if err == nil {
		t.Fatal("expected error for token mismatch")
	}
	if !strings.Contains(err.Error(), "server signature verification failed") {
		t.Errorf("error prefix mismatch, got: %q", err.Error())
	}
}

// The label is compared with the scheme of the key the version resolves to,
// and a genuine signature does not make up for another label.
func TestVerifyLabeledServerSig(t *testing.T) {
	priv, store := installServerKeyForTest(t)
	token := "labeled"
	sig := signForVerifyTest(t, priv, token)

	for _, version := range []uint{0, 1} {
		if err := VerifyLabeledServerSig(store, token, sig, version, "rsa-pss-sha256", time.Now()); err != nil {
			t.Errorf("version %d under the key's label: %v", version, err)
		}
		for _, label := range []string{"", "ed25519", "rsa-oaep-sha256-2048", "RSA-PSS-SHA256"} {
			if err := VerifyLabeledServerSig(store, token, sig, version, label, time.Now()); !errors.Is(err, keepercrypto.ErrSignatureAlgorithm) {
				t.Errorf("version %d under %q: got %v, want ErrSignatureAlgorithm", version, label, err)
			}
		}
	}

	// A key that does not resolve has no scheme to compare with.
	err := VerifyLabeledServerSig(store, token, sig, 99, "rsa-pss-sha256", time.Now())
	if err == nil || !strings.Contains(err.Error(), "failed to get server public key") {
		t.Errorf("an unknown version: %v", err)
	}
	err = VerifyLabeledServerSig(store, "another token", sig, 1, "rsa-pss-sha256", time.Now())
	if err == nil || errors.Is(err, keepercrypto.ErrSignatureAlgorithm) ||
		!strings.Contains(err.Error(), "server signature verification failed") {
		t.Errorf("a signature of another token: %v", err)
	}
}
