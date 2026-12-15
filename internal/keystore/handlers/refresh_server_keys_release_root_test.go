//go:build !keeper_e2e

package handlers

// refresh_server_keys against the release anchor with a root key linked in
// through -ldflags, as a shipped Keeper has it. `make test-release-root`
// generates a throwaway root per run, links its public key in and passes the
// private key file in KEEPER_TEST_THROWAWAY_ROOT_KEY_FILE. Plain `go test`
// has no root linked in and skips these, unless
// KEEPER_TEST_REQUIRE_THROWAWAY_ROOT=1 turns the skip into a failure.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/anchor"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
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

func TestReleaseRootAcceptsASignedSet(t *testing.T) {
	caseAcceptsSet(t, releaseRoot(t))
}

// K4 (lv170, lv174 #3): a set the linked-in root did not sign as served is
// refused and installs nothing over the set already installed.
func TestReleaseRootRefusesASetTheRootDidNotSign(t *testing.T) {
	root := releaseRoot(t)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	k1, k2, k3 := serverKeyForTest(t, 1), serverKeyForTest(t, 2), serverKeyForTest(t, 3)
	next := func() RefreshServerKeysRequest {
		return setRequest(t, root, 2, 2, setKey{version: 1, pem: k1.pem}, setKey{version: 2, pem: k2.pem})
	}
	cases := map[string]struct {
		mutate func(*RefreshServerKeysRequest)
		code   errs.ErrorCode
	}{
		"signed by another key": {func(r *RefreshServerKeysRequest) {
			r.KeySet.RootSignature = signSet(t, other, r.KeySet)
		}, errs.ErrCodeCryptoFailure},
		"root_signature missing": {func(r *RefreshServerKeysRequest) {
			r.KeySet.RootSignature = ""
		}, errs.ErrCodeValidation},
		"root_signature not base64": {func(r *RefreshServerKeysRequest) {
			r.KeySet.RootSignature = "!!!"
		}, errs.ErrCodeValidation},
		"signature of another set": {func(r *RefreshServerKeysRequest) {
			r.KeySet.RootSignature = setRequest(t, root, 3, 2, setKey{version: 2, pem: k2.pem}).KeySet.RootSignature
		}, errs.ErrCodeCryptoFailure},
		"a changed PEM": {func(r *RefreshServerKeysRequest) {
			r.KeySet.Keys[1].PublicKeyPEM = k3.pem
		}, errs.ErrCodeCryptoFailure},
		"a changed active_version (lv174 #3)": {func(r *RefreshServerKeysRequest) {
			r.KeySet.ActiveVersion = 1
		}, errs.ErrCodeCryptoFailure},
		"a changed window": {func(r *RefreshServerKeysRequest) {
			r.KeySet.Keys[0].NotAfterUnix++
		}, errs.ErrCodeCryptoFailure},
		"fingerprint missing": {func(r *RefreshServerKeysRequest) {
			r.RootPublicKeyFingerprint = ""
		}, errs.ErrCodeValidation},
		"fingerprint not the built-in one": {func(r *RefreshServerKeysRequest) {
			r.RootPublicKeyFingerprint = "sha256:" + keychain.PEMSHA256("another root")
		}, errs.ErrCodeCryptoFailure},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			deps, _, store := newTestDeps(t)
			refreshOK(t, deps, setRequest(t, root, 1, 1, setKey{version: 1, pem: k1.pem}))
			req := next()
			c.mutate(&req)
			refusedUnchanged(t, deps, store, req, string(c.code))
			if got, err := resolve(t, store, 0); err != nil || got != k1.pem {
				t.Fatalf("v0 = %q, %v; want the installed v1", got, err)
			}
		})
	}
}

func TestReleaseRootRefusesALowerSequence(t *testing.T) {
	caseRefusesLowerSequence(t, releaseRoot(t))
}

func TestReleaseRootRefusesAnEqualSequenceWithAnotherPayload(t *testing.T) {
	caseRefusesEqualSequenceOtherPayload(t, releaseRoot(t))
}

func TestReleaseRootIdenticalResendChangesNothing(t *testing.T) {
	caseIdenticalResendChangesNothing(t, releaseRoot(t))
}

func TestReleaseRootIdenticalResendRepairsSlots(t *testing.T) {
	caseIdenticalResendRepairsSlots(t, releaseRoot(t))
}

func TestReleaseRootRefusesAChangedPEMForAKnownVersion(t *testing.T) {
	caseRefusesChangedPEMOfKnownVersion(t, releaseRoot(t))
}

func TestReleaseRootExpiredSetInstallsButIsRefusedAtUse(t *testing.T) {
	caseExpiredSetInstallsButIsRefusedAtUse(t, releaseRoot(t))
}

func TestReleaseRootRetiredVersionIsUnusable(t *testing.T) {
	caseRetiredVersionIsUnusable(t, releaseRoot(t))
}

func TestReleaseRootCorruptRecordRefusesRefresh(t *testing.T) {
	caseCorruptRecordRefusesRefresh(t, releaseRoot(t))
}

func TestReleaseRootGetServerPublicKeyUsesTheInstalledSet(t *testing.T) {
	caseGetServerPublicKeyUsesTheInstalledSet(t, releaseRoot(t))
}

func TestReleaseRootRecordReadErrorRefusesRefresh(t *testing.T) {
	caseRecordReadErrorRefusesRefresh(t, releaseRoot(t))
}

func TestReleaseRootRefusesARetiredVersionComingBack(t *testing.T) {
	caseRefusesARetiredVersionComingBack(t, releaseRoot(t))
}

func TestReleaseRootAcceptsASkipAhead(t *testing.T) {
	caseAcceptsASkipAhead(t, releaseRoot(t))
}
