//go:build !keeper_e2e

package handlers

// refresh_server_keys against the release anchor with a root key linked in
// through -ldflags, as a shipped Keeper has it. `make test-release-root`
// generates a throwaway root per run, links its public key in and passes the
// private key file in KEEPER_TEST_THROWAWAY_ROOT_KEY_FILE. Plain `go test`
// has no root linked in and skips these, unless
// KEEPER_TEST_REQUIRE_THROWAWAY_ROOT=1 turns the skip into a failure.

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/anchor"
)

const (
	throwawayRootKeyFileEnv = "KEEPER_TEST_THROWAWAY_ROOT_KEY_FILE"
	requireThrowawayRootEnv = "KEEPER_TEST_REQUIRE_THROWAWAY_ROOT"
)

// releaseRoot returns the private half of the root linked into this test
// binary, after checking that this is the release anchor and that the key
// file pairs with the linked-in public key.
func releaseRoot(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	if anchor.UnverifiedServerKeysAllowed() {
		t.Fatal("the release anchor allows unverified server keys")
	}
	rootPEM, err := anchor.RootPublicKeyPEM()
	if err != nil {
		t.Fatalf("built-in root: %v", err)
	}
	if rootPEM == "" {
		if os.Getenv(requireThrowawayRootEnv) == "1" {
			t.Fatal("no root public key is linked in; run make test-release-root")
		}
		t.Skip("no root public key linked in; make test-release-root runs these")
	}
	path := os.Getenv(throwawayRootKeyFileEnv)
	if path == "" {
		t.Fatalf("a root is linked in but %s is not set", throwawayRootKeyFileEnv)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read throwaway root key: %v", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("throwaway root key file is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse throwaway root key: %v", err)
	}
	priv, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		t.Fatal("throwaway root key is not RSA")
	}
	pubBlock, _ := pem.Decode([]byte(rootPEM))
	if pubBlock == nil {
		t.Fatal("built-in root is not PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(pubBlock.Bytes)
	if err != nil {
		t.Fatalf("parse built-in root: %v", err)
	}
	if !priv.PublicKey.Equal(pub) {
		t.Fatal("the throwaway root key file does not pair with the linked-in root")
	}
	return priv
}

func TestReleaseRootIsLinkedInAndPairsWithTheKeyFile(t *testing.T) {
	releaseRoot(t)
}
