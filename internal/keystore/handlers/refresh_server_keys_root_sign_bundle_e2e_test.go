//go:build keeper_e2e

package handlers

// refresh_server_keys over the two sets of testdata/root-sign-bundle-set-v2.json,
// signed by ariadne cmd/root-sign with a throwaway root (sequence 1 with v1
// active, then sequence 2 with v2 active and v1 kept). Each served set is
// decoded as the request, as the Extension forwards it. Only a keeper_e2e
// build can take a test root key here (KEEPER_ROOT_PUBLIC_KEY_BASE64);
// anchor/root_sign_bundle_test.go checks the same fixture with the root key
// in the release -ldflags slot.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
)

type rootSignBundleFixture struct {
	RootPublicKeyPEM      string            `json:"root_public_key_pem"`
	OtherRootPublicKeyPEM string            `json:"other_root_public_key_pem"`
	ServerKeys            []json.RawMessage `json:"server_keys"`
}

func loadRootSignBundleRequests(t *testing.T) (rootSignBundleFixture, []RefreshServerKeysRequest) {
	t.Helper()
	raw, err := os.ReadFile("../testdata/root-sign-bundle-set-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var f rootSignBundleFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	reqs := make([]RefreshServerKeysRequest, len(f.ServerKeys))
	for i, served := range f.ServerKeys {
		if err := json.Unmarshal(served, &reqs[i]); err != nil {
			t.Fatal(err)
		}
	}
	if len(reqs) != 2 {
		t.Fatalf("fixture has %d sets", len(reqs))
	}
	return f, reqs
}

func setTestRootFromPEM(t *testing.T, pem string) {
	t.Helper()
	t.Setenv("KEEPER_ROOT_PUBLIC_KEY_BASE64", base64.StdEncoding.EncodeToString([]byte(pem)))
}

func TestRefreshServerKeysAcceptsRootSignToolKeySets(t *testing.T) {
	f, reqs := loadRootSignBundleRequests(t)
	setTestRootFromPEM(t, f.RootPublicKeyPEM)
	deps, _, store := newTestDeps(t)

	for i, req := range reqs {
		data := refreshOK(t, deps, req)
		want := make([]uint, 0, len(req.KeySet.Keys))
		for _, k := range req.KeySet.Keys {
			want = append(want, k.Version)
		}
		if !data.RootVerified || data.Sequence != req.KeySet.Sequence || data.ActiveVersion != req.KeySet.ActiveVersion || !reflect.DeepEqual(data.UpdatedVersions, want) {
			t.Fatalf("set %d: response %+v", i, data)
		}
	}
	rec, err := keychain.GetServerKeySetRecord(store)
	if err != nil || rec == nil || rec.Sequence != 2 || rec.ActiveVersion != 2 {
		t.Fatalf("record %+v, %v", rec, err)
	}
	for _, k := range reqs[1].KeySet.Keys {
		if got, _ := keychain.GetServerPublicKeyByVersion(store, k.Version); got != k.PublicKeyPEM {
			t.Fatalf("v%d slot not installed", k.Version)
		}
	}
	if pin, _ := store.Get(config.Service, config.DragPassServerRootPublicKeyFingerprint); pin != reqs[1].RootPublicKeyFingerprint {
		t.Fatalf("fingerprint pin %q", pin)
	}
	// The tool's sets keep their order: the first one is now older.
	refusedUnchanged(t, deps, store, reqs[0], string(errs.ErrCodeCryptoFailure))
}

func TestRefreshServerKeysRefusesAlteredRootSignToolKeySet(t *testing.T) {
	f, _ := loadRootSignBundleRequests(t)
	cases := map[string]struct {
		root   string
		mutate func(r *RefreshServerKeysRequest)
		code   errs.ErrorCode
		msg    string
	}{
		"previous key not_after plus one second": {f.RootPublicKeyPEM, func(r *RefreshServerKeysRequest) {
			r.KeySet.Keys[0].NotAfterUnix++
		}, errs.ErrCodeCryptoFailure, "key set root signature"},
		"active key PEM byte changed": {f.RootPublicKeyPEM, func(r *RefreshServerKeysRequest) {
			r.KeySet.Keys[1].PublicKeyPEM = strings.Replace(r.KeySet.Keys[1].PublicKeyPEM, "MIIB", "MIIC", 1)
		}, errs.ErrCodeValidation, "public_key_pem"},
		"active version swapped": {f.RootPublicKeyPEM, func(r *RefreshServerKeysRequest) {
			r.KeySet.ActiveVersion = 1
		}, errs.ErrCodeCryptoFailure, "key set root signature"},
		"sequence raised": {f.RootPublicKeyPEM, func(r *RefreshServerKeysRequest) {
			r.KeySet.Sequence++
		}, errs.ErrCodeCryptoFailure, "key set root signature"},
		"other root embedded": {f.OtherRootPublicKeyPEM, func(*RefreshServerKeysRequest) {}, errs.ErrCodeCryptoFailure, "root fingerprint mismatch"},
		"other root embedded, its fingerprint claimed": {f.OtherRootPublicKeyPEM, func(r *RefreshServerKeysRequest) {
			r.RootPublicKeyFingerprint = rootFingerprintOfPEM(f.OtherRootPublicKeyPEM)
		}, errs.ErrCodeCryptoFailure, "key set root signature"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			deps, _, store := newTestDeps(t)
			_, reqs := loadRootSignBundleRequests(t)
			req := reqs[1]
			c.mutate(&req)
			setTestRootFromPEM(t, c.root)

			resp := refusedUnchanged(t, deps, store, req, string(c.code))
			if !strings.Contains(resp.Error, c.msg) {
				t.Fatalf("error %q, want %q", resp.Error, c.msg)
			}
		})
	}
}

// rootFingerprintOfPEM is the fingerprint form the server serves and Keeper
// compares: "sha256:" + hex(SHA-256(PEM text)).
func rootFingerprintOfPEM(pem string) string {
	sum := sha256.Sum256([]byte(pem))
	return "sha256:" + hex.EncodeToString(sum[:])
}
