package handlers

// Helpers for the refresh_server_keys tests: per-run server keys, set
// requests signed by a given root (or unsigned), and the store snapshot every
// refusal is compared with.

import (
	stdcrypto "crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/anchor"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// testServerKey is a server signing key generated once per test binary.
type testServerKey struct {
	priv *rsa.PrivateKey
	pem  string
}

var (
	testServerKeysOnce sync.Once
	testServerKeys     [4]testServerKey
	testServerKeysErr  error
)

// serverKeyForTest returns server key n (1 to 4).
func serverKeyForTest(t *testing.T, n int) testServerKey {
	t.Helper()
	testServerKeysOnce.Do(func() {
		for i := range testServerKeys {
			priv, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				testServerKeysErr = err
				return
			}
			der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
			if err != nil {
				testServerKeysErr = err
				return
			}
			testServerKeys[i] = testServerKey{priv: priv, pem: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
		}
	})
	if testServerKeysErr != nil {
		t.Fatal(testServerKeysErr)
	}
	return testServerKeys[n-1]
}

// signToken signs token with the server key, as the server signs decisions.
func (k testServerKey) signToken(t *testing.T, token string) string {
	t.Helper()
	sig, err := crypto.SignData(cryptotest.Private(k.priv), token)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

// setKey is one key of a test set; a zero window means testWindow.
type setKey struct {
	version   uint
	pem       string
	notBefore int64
	notAfter  int64
}

// testWindow is a window around the real clock, so a key is usable now.
func testWindow() (int64, int64) {
	now := time.Now()
	return now.Add(-30 * 24 * time.Hour).Unix(), now.Add(365 * 24 * time.Hour).Unix()
}

// setRequest builds a refresh request for a set. With root non-nil it is
// signed by root and carries the built-in root's fingerprint; with root nil
// it is unsigned and carries no fingerprint.
func setRequest(t *testing.T, root *rsa.PrivateKey, sequence uint64, active uint, keys ...setKey) RefreshServerKeysRequest {
	t.Helper()
	nb, na := testWindow()
	in := ServerKeySetInput{
		Format:        anchor.ServerKeySetFormat,
		Sequence:      sequence,
		IssuedAtUnix:  time.Now().Unix(),
		ActiveVersion: active,
	}
	for _, k := range keys {
		e := ServerKeySetEntryInput{Version: k.version, PublicKeyPEM: k.pem, NotBeforeUnix: k.notBefore, NotAfterUnix: k.notAfter}
		if e.NotBeforeUnix == 0 && e.NotAfterUnix == 0 {
			e.NotBeforeUnix, e.NotAfterUnix = nb, na
		}
		in.Keys = append(in.Keys, e)
	}
	req := RefreshServerKeysRequest{KeySet: in}
	if root != nil {
		fp, err := anchor.ComputeRootKeyFingerprint()
		if err != nil {
			t.Fatal(err)
		}
		req.RootPublicKeyFingerprint = fp
		req.KeySet.RootSignature = signSet(t, root, req.KeySet)
	}
	return req
}

// signSet returns the Base64 root signature over the set's payload.
func signSet(t *testing.T, root *rsa.PrivateKey, in ServerKeySetInput) string {
	t.Helper()
	set, err := in.signedContent()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := anchor.BuildServerKeySetPayload(set)
	if err != nil {
		t.Fatal(err)
	}
	hashed := sha256.Sum256(payload)
	sig, err := rsa.SignPSS(rand.Reader, root, stdcrypto.SHA256, hashed[:], crypto.RSAPSSOptions())
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

// refreshOK runs a refresh that must succeed and returns its response data.
func refreshOK(t *testing.T, deps Deps, req RefreshServerKeysRequest) RefreshServerKeysResponseData {
	t.Helper()
	resp := HandleRefreshServerKeys(deps, req)
	if !resp.Success {
		t.Fatalf("refresh refused: %s (%s)", resp.Error, resp.ErrorCode)
	}
	data, ok := resp.Data.(RefreshServerKeysResponseData)
	if !ok {
		t.Fatalf("response data %T", resp.Data)
	}
	return data
}

// refusedUnchanged runs a refresh that must be refused with code and leave
// every store entry byte-identical.
func refusedUnchanged(t *testing.T, deps Deps, store *testdouble.MemorySecretStore, req RefreshServerKeysRequest, code string) proto.BaseResponse {
	t.Helper()
	before := store.Snapshot()
	resp := HandleRefreshServerKeys(deps, req)
	if resp.Success {
		t.Fatalf("refresh installed: %+v", resp.Data)
	}
	if resp.ErrorCode != code {
		t.Fatalf("error code = %q (%s), want %q", resp.ErrorCode, resp.Error, code)
	}
	if after := store.Snapshot(); !reflect.DeepEqual(before, after) {
		t.Fatalf("a refused refresh changed the store:\nbefore %v\nafter  %v", sortedKeys(before), sortedKeys(after))
	}
	return resp
}

// storeKey is the Snapshot key of a keychain account.
func storeKey(account string) string { return config.Service + "|" + account }

var (
	otherRootOnce sync.Once
	otherRoot     *rsa.PrivateKey
	otherRootErr  error
)

// mustOtherRoot returns a root key that is not the built-in one.
func mustOtherRoot(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	otherRootOnce.Do(func() { otherRoot, otherRootErr = rsa.GenerateKey(rand.Reader, 2048) })
	if otherRootErr != nil {
		t.Fatal(otherRootErr)
	}
	return otherRoot
}

// resolve returns the PEM version resolves to now.
func resolve(t *testing.T, store keychain.SecretStore, version uint) (string, error) {
	t.Helper()
	return keychain.ResolveServerPublicKey(store, version, time.Now())
}
