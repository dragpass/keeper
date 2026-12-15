package localrpc

// Helpers for the server key refresh route tests: a test server whose store
// the test can snapshot, server keys of a chosen size, and refresh requests
// built and signed the way ariadne serves them.

import (
	stdcrypto "crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore"
	"github.com/dragpass/keeper/internal/keystore/anchor"
	keepercrypto "github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/handlers"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

const serverKeyRefreshPath = "/v1/server-keys/refresh"

// newServerKeyTestServer is newTestServer with its store handed back.
func newServerKeyTestServer(t *testing.T) (*Server, *testdouble.MemorySecretStore) {
	t.Helper()
	store := testdouble.NewMemorySecretStore()
	server, err := New(keystore.NewApp(keystore.Deps{Store: store}), []string{testOrigin, NativeExtensionOrigin}, testSecret(t))
	if err != nil {
		t.Fatal(err)
	}
	server.host = "127.0.0.1:47623"
	server.now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	return server, store
}

type routeServerKey struct {
	priv *rsa.PrivateKey
	pem  string
}

var (
	routeServerKeysMu sync.Mutex
	routeServerKeys   = map[int][]routeServerKey{}
)

// routeServerKeysOfSize returns n server keys of the given size, generated
// once per test binary and size.
func routeServerKeysOfSize(t *testing.T, bits, n int) []routeServerKey {
	t.Helper()
	routeServerKeysMu.Lock()
	defer routeServerKeysMu.Unlock()
	for len(routeServerKeys[bits]) < n {
		priv, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		routeServerKeys[bits] = append(routeServerKeys[bits], routeServerKey{
			priv: priv,
			pem:  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		})
	}
	return routeServerKeys[bits][:n]
}

// serverKeySetRequest builds the refresh body for keys (versions
// firstVersion upward) with the last one active. With root non-nil it is signed by root and
// carries fingerprint; with root nil it is unsigned.
func serverKeySetRequest(t *testing.T, root *rsa.PrivateKey, fingerprint string, sequence uint64, firstVersion uint, keys []routeServerKey) handlers.RefreshServerKeysRequest {
	t.Helper()
	now := time.Now()
	in := handlers.ServerKeySetInput{
		Format:        anchor.ServerKeySetFormat,
		Sequence:      sequence,
		IssuedAtUnix:  now.Unix(),
		ActiveVersion: firstVersion + uint(len(keys)) - 1,
	}
	set := anchor.ServerKeySet{Sequence: sequence, IssuedAt: in.IssuedAtUnix, ActiveVersion: in.ActiveVersion}
	notBefore, notAfter := now.Add(-30*24*time.Hour).Unix(), now.Add(365*24*time.Hour).Unix()
	for i, key := range keys {
		version := firstVersion + uint(i)
		in.Keys = append(in.Keys, handlers.ServerKeySetEntryInput{Version: version, PublicKeyPEM: key.pem, NotBeforeUnix: notBefore, NotAfterUnix: notAfter})
		set.Entries = append(set.Entries, anchor.ServerKeySetEntry{Version: version, PEMSHA256: keychain.PEMSHA256(key.pem), NotBefore: notBefore, NotAfter: notAfter})
	}
	request := handlers.RefreshServerKeysRequest{RootPublicKeyFingerprint: fingerprint, KeySet: in}
	if root != nil {
		payload, err := anchor.BuildServerKeySetPayload(set)
		if err != nil {
			t.Fatal(err)
		}
		hashed := sha256.Sum256(payload)
		sig, err := rsa.SignPSS(rand.Reader, root, stdcrypto.SHA256, hashed[:], keepercrypto.RSAPSSOptions())
		if err != nil {
			t.Fatal(err)
		}
		request.KeySet.RootSignature = base64.StdEncoding.EncodeToString(sig)
	}
	return request
}

// postRefreshUnchanged posts body to the route and requires the given HTTP
// status and a byte-identical store.
func postRefreshUnchanged(t *testing.T, server *Server, store *testdouble.MemorySecretStore, session, csrf, body string, want int) {
	t.Helper()
	before := store.Snapshot()
	response := localRequest(server, http.MethodPost, serverKeyRefreshPath, body, session, csrf)
	if response.Code != want {
		t.Fatalf("status=%d body=%s, want %d", response.Code, response.Body.String(), want)
	}
	if after := store.Snapshot(); !reflect.DeepEqual(before, after) {
		t.Fatalf("a refused refresh changed the store")
	}
}
