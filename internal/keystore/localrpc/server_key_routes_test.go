package localrpc

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// The route decodes strictly: an unknown field at the top or inside a key
// entry is refused before refresh_server_keys runs, and nothing is stored.
func TestServerKeyRefreshRouteRefusesUnknownFields(t *testing.T) {
	server, store := newServerKeyTestServer(t)
	session, csrf := openTestSession(t, server)
	valid := mustJSON(t, serverKeySetRequest(t, nil, "", 1, 1, routeServerKeysOfSize(t, 2048, 1)))

	topLevel := strings.Replace(valid, `{"root_public_key_fingerprint"`, `{"extra":true,"root_public_key_fingerprint"`, 1)
	inEntry := strings.Replace(valid, `"keys":[{"version":1,`, `"keys":[{"version":1,"extra":true,`, 1)
	for name, body := range map[string]string{"top level": topLevel, "key entry": inEntry} {
		if body == valid {
			t.Fatalf("%s: the unknown field was not inserted", name)
		}
		t.Run(name, func(t *testing.T) {
			postRefreshUnchanged(t, server, store, session, csrf, body, http.StatusBadRequest)
		})
	}
}

// largeSetFirstVersion and largeSetSequence give a set the number widths a
// long-lived deployment reaches. Versions and the sequence only grow, and 8
// RSA-4096 entries numbered 1 to 8 under sequence 1 are already 8168 bytes,
// 24 below the default cap, so the cap must not depend on how far the
// numbering has gone.
const (
	largeSetFirstVersion = 10_001
	largeSetSequence     = 10_000
)

// The largest set the server can serve (8 entries, RSA-4096 keys and root)
// reaches the action; a body above the route's cap is refused before it.
func TestServerKeyRefreshRouteCapsTheOpenedBody(t *testing.T) {
	server, store := newServerKeyTestServer(t)
	session, csrf := openTestSession(t, server)
	keys := routeServerKeysOfSize(t, 4096, 9)
	largest := mustJSON(t, serverKeySetRequest(t, keys[8].priv, "sha256:"+strings.Repeat("0", 64), largeSetSequence, largeSetFirstVersion, keys[:8]))
	if len(largest) <= maxRequestBytes {
		t.Fatalf("the largest set is %d bytes, not above the default cap %d", len(largest), maxRequestBytes)
	}
	if len(largest) > serverKeyRefreshMaxRequestBytes {
		t.Fatalf("the largest set is %d bytes, above the route cap %d", len(largest), serverKeyRefreshMaxRequestBytes)
	}
	// This build has no root, so the action runs and refuses; the cap is
	// what this test is about, and an answered request passed it.
	if response := localRequest(server, http.MethodPost, serverKeyRefreshPath, largest, session, csrf); response.Code != http.StatusOK {
		t.Fatalf("largest set: status=%d body=%s, want 200", response.Code, response.Body.String())
	}

	oversized := serverKeySetRequest(t, nil, "", 1, 1, keys[:1])
	oversized.KeySet.Keys[0].PublicKeyPEM = strings.Repeat("A", serverKeyRefreshMaxRequestBytes)
	postRefreshUnchanged(t, server, store, session, csrf, mustJSON(t, oversized), http.StatusBadRequest)
}

// The route has every App route's caller checks: no session, a wrong CSRF
// token, another Origin or an unsealed body is refused before the action.
func TestServerKeyRefreshRouteRefusesUnauthenticatedCallers(t *testing.T) {
	server, store := newServerKeyTestServer(t)
	session, csrf := openTestSession(t, server)
	body := mustJSON(t, serverKeySetRequest(t, nil, "", 1, 1, routeServerKeysOfSize(t, 2048, 1)))

	cases := map[string]struct {
		send func() int
		want int
	}{
		"no session": {func() int {
			return localRequest(server, http.MethodPost, serverKeyRefreshPath, body, "", "").Code
		}, http.StatusUnauthorized},
		"unknown session": {func() int {
			return localRequest(server, http.MethodPost, serverKeyRefreshPath, body, "not-a-session", csrf).Code
		}, http.StatusUnauthorized},
		"wrong csrf": {func() int {
			return localRequest(server, http.MethodPost, serverKeyRefreshPath, body, session, "wrong-csrf").Code
		}, http.StatusForbidden},
		"another origin": {func() int {
			return localRequestFromOrigin(server, http.MethodPost, serverKeyRefreshPath, body, session, csrf, "https://evil.example").Code
		}, http.StatusForbidden},
		"unsealed body": {func() int {
			return localRawRequest(server, http.MethodPost, serverKeyRefreshPath, body, session, csrf).Code
		}, http.StatusForbidden},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			before := store.Snapshot()
			if got := c.send(); got != c.want {
				t.Fatalf("status=%d, want %d", got, c.want)
			}
			if after := store.Snapshot(); !reflect.DeepEqual(before, after) {
				t.Fatal("a refused caller changed the store")
			}
		})
	}
}
