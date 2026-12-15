//go:build keeper_e2e

package localrpc

// The server key refresh route in a keeper_e2e build, where a test trusts a
// root it generated through KEEPER_ROOT_PUBLIC_KEY_BASE64. The route only
// carries the App's bytes to refresh_server_keys; the refusals below keep
// that action's codes and install nothing.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/handlers"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// trustRoot makes key the environment root for the test and returns its
// fingerprint, computed as ariadne computes it.
func trustRoot(t *testing.T, key routeServerKey) string {
	t.Helper()
	t.Setenv("KEEPER_ROOT_PUBLIC_KEY_BASE64", base64.StdEncoding.EncodeToString([]byte(key.pem)))
	sum := sha256.Sum256([]byte(key.pem))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// refreshOverRoute posts request and returns the action's envelope.
func refreshOverRoute(t *testing.T, server *Server, session, csrf string, request handlers.RefreshServerKeysRequest) routeResult {
	t.Helper()
	code, result, body := callRoute(t, server, session, csrf, serverKeyRefreshPath, request)
	if code != http.StatusOK {
		t.Fatalf("refresh route: status=%d body=%s", code, body)
	}
	return result
}

func refreshInstalled(t *testing.T, result routeResult) handlers.RefreshServerKeysResponseData {
	t.Helper()
	if !result.Success {
		t.Fatalf("refresh refused: %s (%s)", result.Error, result.ErrorCode)
	}
	var data handlers.RefreshServerKeysResponseData
	if err := json.Unmarshal(result.Data, &data); err != nil {
		t.Fatal(err)
	}
	return data
}

func refusedOverRoute(t *testing.T, server *Server, store *testdouble.MemorySecretStore, session, csrf string, request handlers.RefreshServerKeysRequest, code errs.ErrorCode) {
	t.Helper()
	before := store.Snapshot()
	result := refreshOverRoute(t, server, session, csrf, request)
	if result.Success {
		t.Fatalf("refresh installed: %+v", result.Data)
	}
	if result.ErrorCode != string(code) {
		t.Fatalf("error code=%q (%s), want %q", result.ErrorCode, result.Error, code)
	}
	if after := store.Snapshot(); !reflect.DeepEqual(before, after) {
		t.Fatal("a refused refresh changed the store")
	}
}

// The App forwards the served set to the route and Keeper installs it with
// the root verified; the new active version then resolves.
func TestE2EServerKeyRefreshRouteInstallsARootSignedSet(t *testing.T) {
	server, store := newServerKeyTestServer(t)
	session, csrf := openTestSession(t, server)
	keys := routeServerKeysOfSize(t, 2048, 3)
	fingerprint := trustRoot(t, keys[2])

	started := time.Now()
	data := refreshInstalled(t, refreshOverRoute(t, server, session, csrf, serverKeySetRequest(t, keys[2].priv, fingerprint, 2, 1, keys[:2])))
	t.Logf("refresh over the route took %s", time.Since(started))
	if !data.RootVerified || data.Sequence != 2 || data.ActiveVersion != 2 {
		t.Fatalf("answer=%+v, want root_verified sequence 2 active 2", data)
	}
	got, err := keychain.ResolveServerPublicKey(store, 2, time.Now())
	if err != nil || got != keys[1].pem {
		t.Fatalf("version 2 does not resolve to the installed key: %v", err)
	}
}

// The largest set the server can serve installs through the route.
func TestE2EServerKeyRefreshRouteInstallsTheLargestSet(t *testing.T) {
	server, _ := newServerKeyTestServer(t)
	session, csrf := openTestSession(t, server)
	keys := routeServerKeysOfSize(t, 4096, 9)
	fingerprint := trustRoot(t, keys[8])

	data := refreshInstalled(t, refreshOverRoute(t, server, session, csrf, serverKeySetRequest(t, keys[8].priv, fingerprint, largeSetSequence, largeSetFirstVersion, keys[:8])))
	if !data.RootVerified || data.ActiveVersion != largeSetFirstVersion+7 || len(data.UpdatedVersions) != 8 {
		t.Fatalf("answer=%+v, want 8 versions installed, root verified", data)
	}
}

// A set the action refuses over Native Messaging is refused the same way over
// the route, with the same code, and installs nothing.
func TestE2EServerKeyRefreshRouteKeepsTheActionRefusals(t *testing.T) {
	server, store := newServerKeyTestServer(t)
	session, csrf := openTestSession(t, server)
	keys := routeServerKeysOfSize(t, 2048, 4)
	root, other := keys[2], keys[3]
	fingerprint := trustRoot(t, root)

	refusedOverRoute(t, server, store, session, csrf, serverKeySetRequest(t, other.priv, fingerprint, 1, 1, keys[:1]), errs.ErrCodeCryptoFailure)

	unsigned := serverKeySetRequest(t, nil, fingerprint, 1, 1, keys[:1])
	refusedOverRoute(t, server, store, session, csrf, unsigned, errs.ErrCodeValidation)

	noFingerprint := serverKeySetRequest(t, root.priv, "", 1, 1, keys[:1])
	refusedOverRoute(t, server, store, session, csrf, noFingerprint, errs.ErrCodeValidation)

	refreshInstalled(t, refreshOverRoute(t, server, session, csrf, serverKeySetRequest(t, root.priv, fingerprint, 3, 1, keys[:2])))
	refusedOverRoute(t, server, store, session, csrf, serverKeySetRequest(t, root.priv, fingerprint, 2, 1, keys[:2]), errs.ErrCodeCryptoFailure)

	// A substituted key under a version already installed.
	substituted := []routeServerKey{keys[0], other}
	refusedOverRoute(t, server, store, session, csrf, serverKeySetRequest(t, root.priv, fingerprint, 4, 1, substituted), errs.ErrCodeCryptoFailure)
}
