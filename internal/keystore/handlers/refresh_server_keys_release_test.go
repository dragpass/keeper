//go:build !keeper_e2e

package handlers

import (
	"testing"

	"github.com/dragpass/keeper/internal/keystore/anchor"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
)

// A release Keeper with no root key built in cannot tell a server key set the
// API published from one any local caller made up, so it installs nothing:
// no slot, no set record, no fingerprint pin. The keys it already holds keep
// verifying server decisions (lv78 review F1).
func TestReleaseRefreshServerKeysWithoutARootKeyInstallsNothing(t *testing.T) {
	if pem, _ := anchor.RootPublicKeyPEM(); pem != "" {
		t.Skip("a root is linked in; this case needs a build without one")
	}
	deps, _, store := newTestDeps(t)
	const pinned = "-----BEGIN PUBLIC KEY-----\nPINNED\n-----END PUBLIC KEY-----\n"
	if err := keychain.SaveServerPublicKeyForVersion(store, 1, pinned); err != nil {
		t.Fatal(err)
	}

	req := setRequest(t, nil, 1, 7, setKey{version: 7, pem: serverKeyForTest(t, 1).pem})
	req.RootPublicKeyFingerprint = "sha256:unverified"
	refusedUnchanged(t, deps, store, req, string(errs.ErrCodeCryptoFailure))

	if got, err := resolve(t, store, 0); err != nil || got != pinned {
		t.Fatalf("v0 = %q, %v; want the pinned v1", got, err)
	}
}
