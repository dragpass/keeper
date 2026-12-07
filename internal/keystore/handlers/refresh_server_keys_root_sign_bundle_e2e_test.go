//go:build keeper_e2e

package handlers

// refresh_server_keys over the key set a real ariadne release build served
// after offline root signing with ariadne cmd/root-sign (lv126): v1 signed and
// activated on a new database, then v2 rotated in, v1 deprecated. The served
// JSON is decoded as the request, as the Extension forwards it. Only a
// keeper_e2e build can take a test root key here (KEEPER_ROOT_PUBLIC_KEY_BASE64);
// anchor/root_sign_bundle_test.go checks the same fixture with the root key in
// the release -ldflags slot.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
)

type rootSignBundleFixture struct {
	RootPublicKeyPEM      string          `json:"root_public_key_pem"`
	OtherRootPublicKeyPEM string          `json:"other_root_public_key_pem"`
	ServerKeys            json.RawMessage `json:"server_keys"`
}

// loadRootSignBundleRequest returns the fixture and a fresh request decoded
// from the served JSON, so each case can change its own copy.
func loadRootSignBundleRequest(t *testing.T) (rootSignBundleFixture, RefreshServerKeysRequest) {
	t.Helper()
	raw, err := os.ReadFile("../testdata/root-sign-bundle-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var f rootSignBundleFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	var req RefreshServerKeysRequest
	if err := json.Unmarshal(f.ServerKeys, &req); err != nil {
		t.Fatal(err)
	}
	return f, req
}

func TestRefreshServerKeysAcceptsRootSignToolKeySet(t *testing.T) {
	deps, _, store := newTestDeps(t)
	resetServerKeySlots(t, store)
	f, req := loadRootSignBundleRequest(t)
	withTempRootPublicKey(t, f.RootPublicKeyPEM)

	resp := HandleRefreshServerKeys(deps, req)
	if !resp.Success {
		t.Fatalf("tool-signed key set refused: %s %s", resp.ErrorCode, resp.Error)
	}
	data := resp.Data.(RefreshServerKeysResponseData)
	if !data.RootVerified || data.ActiveVersion != 2 || len(data.UpdatedVersions) != 2 {
		t.Fatalf("response = %+v", data)
	}
	for _, k := range req.Keys {
		if got, _ := keychain.GetServerPublicKeyByVersion(store, k.Version); got != k.PublicKeyPEM {
			t.Fatalf("v%d slot holds another PEM", k.Version)
		}
	}
	if pin, _ := keychain.GetRootPublicKeyFingerprint(store); pin != req.RootPublicKeyFingerprint {
		t.Fatalf("fingerprint pin = %q", pin)
	}
}

func TestRefreshServerKeysRefusesAlteredRootSignToolKeySet(t *testing.T) {
	f, _ := loadRootSignBundleRequest(t)
	cases := map[string]struct {
		root   string
		mutate func(r *RefreshServerKeysRequest)
		code   errs.ErrorCode
		msg    string
	}{
		"deprecated key expires_at plus one second": {f.RootPublicKeyPEM, func(r *RefreshServerKeysRequest) {
			for i := range r.Keys {
				if r.Keys[i].Status == "deprecated" {
					r.Keys[i].ExpiresAt = r.Keys[i].ExpiresAt.Add(time.Second)
				}
			}
		}, errs.ErrCodeCryptoFailure, "(v1): root signature verify"},
		"active key PEM byte changed": {f.RootPublicKeyPEM, func(r *RefreshServerKeysRequest) {
			for i := range r.Keys {
				if r.Keys[i].Status == "active" {
					r.Keys[i].PublicKeyPEM = strings.Replace(r.Keys[i].PublicKeyPEM, "MIIB", "MIIC", 1)
				}
			}
		}, errs.ErrCodeCryptoFailure, "(v2): root signature verify"},
		"other root embedded": {f.OtherRootPublicKeyPEM, func(*RefreshServerKeysRequest) {}, errs.ErrCodeCryptoFailure, "root fingerprint mismatch"},
		"other root embedded, its fingerprint claimed": {f.OtherRootPublicKeyPEM, func(r *RefreshServerKeysRequest) {
			r.RootPublicKeyFingerprint = rootFingerprintOfPEM(f.OtherRootPublicKeyPEM)
		}, errs.ErrCodeCryptoFailure, "root signature verify"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			deps, _, store := newTestDeps(t)
			resetServerKeySlots(t, store)
			_, req := loadRootSignBundleRequest(t)
			c.mutate(&req)
			withTempRootPublicKey(t, c.root)

			resp := HandleRefreshServerKeys(deps, req)
			if resp.Success || resp.ErrorCode != string(c.code) || !strings.Contains(resp.Error, c.msg) {
				t.Fatalf("resp = %+v", resp)
			}
			for _, k := range req.Keys {
				if _, err := keychain.GetServerPublicKeyByVersion(store, k.Version); err == nil {
					t.Fatalf("v%d installed from a refused set", k.Version)
				}
			}
			if pin, _ := keychain.GetRootPublicKeyFingerprint(store); pin != "" {
				t.Fatalf("fingerprint pinned from a refused set: %q", pin)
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
