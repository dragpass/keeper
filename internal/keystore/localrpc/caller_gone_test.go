package localrpc

import (
	"bytes"
	"encoding/base64"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore"
	"github.com/dragpass/keeper/internal/keystore/chatstate"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// heldStore is a memory store whose next Get, once armed, blocks until the
// test releases it: the stand-in for a keyring call waiting on a prompt
// nobody answers (lv102 Part E). It counts writes and deletes so a test can
// show a refused request changed nothing.
type heldStore struct {
	*testdouble.MemorySecretStore
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
	writes  atomic.Int32
}

func newHeldStore() *heldStore {
	return &heldStore{
		MemorySecretStore: testdouble.NewMemorySecretStore(),
		entered:           make(chan struct{}),
		release:           make(chan struct{}),
	}
}

func (s *heldStore) Get(service, account string) (string, error) {
	if s.armed.CompareAndSwap(true, false) {
		close(s.entered)
		<-s.release
	}
	return s.MemorySecretStore.Get(service, account)
}

func (s *heldStore) Set(service, account, value string) error {
	s.writes.Add(1)
	return s.MemorySecretStore.Set(service, account, value)
}

func (s *heldStore) Delete(service, account string) error {
	s.writes.Add(1)
	return s.MemorySecretStore.Delete(service, account)
}

// heldOwner is a real loopback owner around a Server whose App uses a
// heldStore. For the watched path it reports when the server saw the client
// leave (gone) and when the handler returned (done).
type heldOwner struct {
	server *Server
	store  *heldStore
	logs   *testdouble.MemoryLogger
	secret interface{ NativeProxyKey() []byte }
	watch  string
	gone   chan struct{}
	done   chan struct{}
	// watched lets only the first request on the watched path be tracked.
	watched atomic.Bool
}

func newHeldOwner(t *testing.T, watch string) *heldOwner {
	return newHeldOwnerWithWrite(t, watch, 0)
}

// newHeldOwnerWithWrite sets the server write deadline (the default when 0)
// before the listener starts, as ServeListener would.
func newHeldOwnerWithWrite(t *testing.T, watch string, writeTimeout time.Duration) *heldOwner {
	t.Helper()
	return newHeldOwnerWith(t, watch, writeTimeout, nil)
}

// newHeldOwnerWith also sets the App's clock (time.Now when nil).
func newHeldOwnerWith(t *testing.T, watch string, writeTimeout time.Duration, clock keystore.Clock) *heldOwner {
	t.Helper()
	t.Setenv(chatstate.RootEnvVar, filepath.Join(t.TempDir(), "chat-state"))
	secret := testSecret(t)
	owner := &heldOwner{
		store: newHeldStore(),
		logs:  testdouble.NewMemoryLogger(),
		watch: watch,
		gone:  make(chan struct{}),
		done:  make(chan struct{}),
	}
	owner.secret = secret
	server, err := New(keystore.NewApp(keystore.Deps{Store: owner.store, Logger: owner.logs, Clock: clock}), []string{testOrigin, NativeExtensionOrigin}, secret)
	if err != nil {
		t.Fatal(err)
	}
	server.now = time.Now
	if writeTimeout > 0 {
		server.writeTimeout = writeTimeout
	}
	owner.server = server
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server.host = listener.Addr().String()
	httpServer := &http.Server{
		ReadHeaderTimeout: 3 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != owner.watch || !owner.watched.CompareAndSwap(false, true) {
				server.Handler().ServeHTTP(w, r)
				return
			}
			go func() {
				<-r.Context().Done()
				close(owner.gone)
			}()
			defer close(owner.done)
			server.Handler().ServeHTTP(w, r)
		}),
	}
	// The write deadline is set per connection the way ServeListener sets it.
	httpServer.WriteTimeout = server.writeTimeout
	go func() { _ = httpServer.Serve(listener) }()
	t.Cleanup(func() { _ = httpServer.Close() })
	return owner
}

// holdLock starts a request that takes requestMu and then waits inside the
// keyring until release. It returns once the request is inside the store.
func (o *heldOwner) holdLock(t *testing.T) (finished chan struct{}) {
	t.Helper()
	o.store.armed.Store(true)
	finished = make(chan struct{})
	go func() {
		o.server.app.HandleRequest([]byte(`{"action":"request_key_status"}`))
		close(finished)
	}()
	select {
	case <-o.store.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the first request never reached the keyring")
	}
	return finished
}

func (o *heldOwner) waitGone(t *testing.T) {
	t.Helper()
	select {
	case <-o.gone:
	case <-time.After(5 * time.Second):
		t.Fatal("the owner never saw the client leave")
	}
}

// releaseAndSettle lets the held request finish and waits for the watched
// handler to return, so every later assertion sees the final state.
func (o *heldOwner) releaseAndSettle(t *testing.T, first chan struct{}) {
	t.Helper()
	close(o.store.release)
	<-first
	select {
	case <-o.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the watched handler did not return")
	}
}

// lv102 Part E run 3: a proxied reset_device_identity whose caller had been
// told "Keeper owner request failed" ran 41 s later, once requestMu was free,
// and erased the device's chat state and slots.
func TestProxiedResetWhoseProxyGaveUpDoesNotRunLater(t *testing.T) {
	prev := nativeProxyTimeout
	nativeProxyTimeout = 200 * time.Millisecond
	t.Cleanup(func() { nativeProxyTimeout = prev })

	owner := newHeldOwner(t, "/v1/native-proxy/message")
	if err := keychain.SaveSessionCode(owner.store, "SESSION-CODE"); err != nil {
		t.Fatal(err)
	}
	owner.store.writes.Store(0)
	_, _, proxy, err := acquireNativeOwnerAt(owner.server.host, owner.secret.NativeProxyKey(), time.Second)
	if err != nil || proxy == nil {
		t.Fatalf("acquire: %v", err)
	}

	first := owner.holdLock(t)
	if _, err := proxy.Forward([]byte(`{"action":"reset_device_identity","request_id":"stale-reset","payload":{}}`)); err == nil {
		t.Fatal("the proxy got an answer while the owner was held")
	}
	owner.waitGone(t)
	owner.releaseAndSettle(t, first)

	if code, err := keychain.GetSessionCode(owner.store); err != nil || code != "SESSION-CODE" {
		t.Fatalf("a reset whose caller had been told it failed ran later: session code err=%v, writes=%d", err, owner.store.writes.Load())
	}
	if n := owner.store.writes.Load(); n != 0 {
		t.Fatalf("a refused request wrote to the keychain %d time(s)", n)
	}
	if !owner.logs.Contains("action refused before dispatch: reset_device_identity") {
		t.Fatalf("no refusal logged: %v", owner.logs.Messages())
	}
}

// openAppClient opens an App session to the held owner whose requests give
// up after timeout.
func (o *heldOwner) openAppClient(t *testing.T, timeout time.Duration) *testAppClient {
	t.Helper()
	client := &testAppClient{address: o.server.host, origin: testOrigin, pairingKey: o.server.appKey}
	if err := client.open(); err != nil {
		t.Fatalf("open session: %v", err)
	}
	client.timeout = timeout
	return client
}

func testDeviceKey() string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
}

// A composed App route (device forget: status, then delete) queued behind a
// held request whose App client gave up is not run once the lock frees.
func TestAppComposedRouteWhoseClientGaveUpDoesNotRunLater(t *testing.T) {
	owner := newHeldOwner(t, "/v1/device/forget")
	if err := testdouble.SeedDeviceKey(owner.store, testDeviceKey()); err != nil {
		t.Fatal(err)
	}
	client := owner.openAppClient(t, 200*time.Millisecond)
	owner.store.writes.Store(0)

	first := owner.holdLock(t)
	if _, err := client.call("/v1/device/forget", map[string]any{}); err == nil {
		t.Fatal("the App got an answer while the owner was held")
	}
	owner.waitGone(t)
	owner.releaseAndSettle(t, first)

	if key, err := keychain.GetDeviceKey(owner.store); err != nil || key != testDeviceKey() {
		t.Fatalf("a device forget whose App had given up ran later: err=%v, writes=%d", err, owner.store.writes.Load())
	}
	if n := owner.store.writes.Load(); n != 0 {
		t.Fatalf("a refused request wrote to the keychain %d time(s)", n)
	}
}

// A single-action App route (device sign-out removes the device master and
// marks the binding signed out) queued behind a held request whose App
// client gave up is not run once the lock frees.
func TestAppRouteWhoseClientGaveUpDoesNotRunLater(t *testing.T) {
	owner := newHeldOwner(t, "/v1/device/signout")
	if err := testdouble.SeedPersonalDeviceWrappedDEK(owner.store, "WRAPPED-DEK"); err != nil {
		t.Fatal(err)
	}
	client := owner.openAppClient(t, 200*time.Millisecond)
	owner.store.writes.Store(0)

	first := owner.holdLock(t)
	if _, err := client.call("/v1/device/signout", map[string]any{}); err == nil {
		t.Fatal("the App got an answer while the owner was held")
	}
	owner.waitGone(t)
	owner.releaseAndSettle(t, first)

	if wrapped, err := keychain.GetPersonalDeviceWrappedDEK(owner.store); err != nil || wrapped != "WRAPPED-DEK" {
		t.Fatalf("a device sign-out whose App had given up ran later: err=%v, writes=%d", err, owner.store.writes.Load())
	}
	if n := owner.store.writes.Load(); n != 0 {
		t.Fatalf("a refused request wrote to the keychain %d time(s)", n)
	}
	if !owner.logs.Contains("action refused before dispatch: device_signout") {
		t.Fatalf("no refusal logged: %v", owner.logs.Messages())
	}
}

// A client that keeps waiting past the server's write deadline can no longer
// receive the answer, so a request admitted after that deadline is refused
// even though the connection is still open.
func TestRequestPastItsWriteDeadlineDoesNotRun(t *testing.T) {
	owner := newHeldOwnerWithWrite(t, "/v1/device/signout", 200*time.Millisecond)
	if err := testdouble.SeedPersonalDeviceWrappedDEK(owner.store, "WRAPPED-DEK"); err != nil {
		t.Fatal(err)
	}
	client := owner.openAppClient(t, 5*time.Second)
	owner.store.writes.Store(0)

	first := owner.holdLock(t)
	answered := make(chan error, 1)
	go func() {
		_, err := client.call("/v1/device/signout", map[string]any{})
		answered <- err
	}()
	// The deadline is a time, so the test waits past it; the client is
	// still connected and waiting.
	time.Sleep(600 * time.Millisecond)
	select {
	case err := <-answered:
		t.Fatalf("the client stopped waiting before the release: %v", err)
	default:
	}
	owner.releaseAndSettle(t, first)
	if err := <-answered; err == nil {
		t.Fatal("an answer arrived after the write deadline")
	}

	if wrapped, err := keychain.GetPersonalDeviceWrappedDEK(owner.store); err != nil || wrapped != "WRAPPED-DEK" {
		t.Fatalf("a request admitted past its write deadline ran: err=%v, writes=%d", err, owner.store.writes.Load())
	}
	if n := owner.store.writes.Load(); n != 0 {
		t.Fatalf("a refused request wrote to the keychain %d time(s)", n)
	}
}

// A chat runtime claim queued behind a held request (in the lv102 run it
// also held Server.mu) whose App gave up does not take the lease once the
// lock frees: another holder's claim is then granted.
func TestStaleChatRuntimeClaimIsNotGranted(t *testing.T) {
	owner := newHeldOwner(t, "/v1/chat/runtime/claim")
	stale := owner.openAppClient(t, 200*time.Millisecond)
	fresh := owner.openAppClient(t, 5*time.Second)
	owner.store.writes.Store(0)

	first := owner.holdLock(t)
	if _, err := stale.claim(routeHolder); err == nil {
		t.Fatal("the App got an answer while the owner was held")
	}
	owner.waitGone(t)
	owner.releaseAndSettle(t, first)
	if n := owner.store.writes.Load(); n != 0 {
		t.Fatalf("a stale claim wrote to the keychain %d time(s)", n)
	}

	granted, err := fresh.claim(routeOtherHolder)
	if err != nil || !granted.Success {
		t.Fatalf("a stale claim kept the lease: %+v, %v", granted, err)
	}
}

// A request whose own admission read waited on the keyring (the chat
// sign-in check every /v1/chat/ route runs) and whose App gave up meanwhile
// is refused before its handler, not run when the read returns.
func TestAdmissionWaitThenCallerGoneIsRefused(t *testing.T) {
	owner := newHeldOwner(t, "/v1/chat/mls_leaf_status")
	client := owner.openAppClient(t, 200*time.Millisecond)

	owner.store.armed.Store(true)
	answered := make(chan error, 1)
	go func() {
		_, err := client.call("/v1/chat/mls_leaf_status", map[string]string{"account_id": routeOwner})
		answered <- err
	}()
	select {
	case <-owner.store.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the admission never reached the keyring")
	}
	if err := <-answered; err == nil {
		t.Fatal("the App got an answer while the admission was held")
	}
	owner.waitGone(t)
	close(owner.store.release)
	select {
	case <-owner.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the watched handler did not return")
	}

	if !owner.logs.Contains("action refused before dispatch: mls_leaf_status") {
		t.Fatalf("the action ran after its caller left: %v", owner.logs.Messages())
	}
}

// Control: a request queued behind a held one whose App is still waiting,
// within its write deadline, runs once the lock frees and its answer arrives.
func TestQueuedRequestWhoseCallerStillWaitsRuns(t *testing.T) {
	owner := newHeldOwner(t, "/v1/device/signout")
	if err := testdouble.SeedPersonalDeviceWrappedDEK(owner.store, "WRAPPED-DEK"); err != nil {
		t.Fatal(err)
	}
	client := owner.openAppClient(t, 5*time.Second)

	first := owner.holdLock(t)
	answered := make(chan error, 1)
	var response struct{ success bool }
	go func() {
		result, err := client.call("/v1/device/signout", map[string]any{})
		response.success = result.Success
		answered <- err
	}()
	time.Sleep(100 * time.Millisecond)
	owner.releaseAndSettle(t, first)
	if err := <-answered; err != nil || !response.success {
		t.Fatalf("a request whose App still waited was not served: %v", err)
	}
	if _, err := keychain.GetPersonalDeviceWrappedDEK(owner.store); err == nil {
		t.Fatal("the served sign-out did not remove the device master")
	}
}
