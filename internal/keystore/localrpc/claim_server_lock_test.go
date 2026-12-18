package localrpc

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// startHeldClaim sends a chat runtime claim whose own sign-in read waits in
// the keyring (the stand-in for an unanswered prompt) and returns once the
// claim is inside it, holding App.requestMu.
func startHeldClaim(t *testing.T, owner *heldOwner, client *testAppClient, holder string) chan error {
	t.Helper()
	owner.store.armed.Store(true)
	answered := make(chan error, 1)
	go func() {
		response, err := client.claim(holder)
		if err == nil && !response.Success {
			err = &claimRefused{code: response.ErrorCode}
		}
		answered <- err
	}()
	select {
	case <-owner.store.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the claim never reached the keyring")
	}
	return answered
}

type claimRefused struct{ code string }

func (c *claimRefused) Error() string { return "claim refused: " + c.code }

// lv175 W4: a claim waiting on the keyring under App.requestMu does not hold
// Server.mu, so a new App session can still be opened (lv102 Part E run 1:
// every later request waited in refreshSecret).
func TestChatRuntimeClaimDoesNotHoldServerLockAcrossTheKeyring(t *testing.T) {
	owner := newHeldOwner(t, "/v1/chat/runtime/claim")
	client := owner.openAppClient(t, 5*time.Second)
	answered := startHeldClaim(t, owner, client, routeHolder)

	opened := make(chan error, 1)
	go func() {
		other := &testAppClient{address: owner.server.host, origin: testOrigin, pairingKey: owner.server.appKey, timeout: 5 * time.Second}
		opened <- other.open()
	}()
	select {
	case err := <-opened:
		if err != nil {
			t.Errorf("open a session while a claim waits: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Error("a new App session waited behind a claim parked in the keyring (Server.mu held)")
	}
	close(owner.store.release)
	if err := <-answered; err != nil {
		t.Fatalf("the held claim, once released: %v", err)
	}
}

// lv175 W4 race: the claim's session is closed while the claim waits. The
// close is not held up, the claim answers the session-gone refusal (401), and
// no lease stays bound to the closed session: another holder's claim is then
// granted. Both actors are armed (the claim inside the keyring, the close
// sent) before the claim is released.
func TestChatRuntimeClaimForASessionClosedDuringTheClaimIsNotBound(t *testing.T) {
	owner := newHeldOwner(t, "/v1/chat/runtime/claim")
	client := owner.openAppClient(t, 5*time.Second)
	fresh := owner.openAppClient(t, 5*time.Second)
	answered := startHeldClaim(t, owner, client, routeHolder)

	closed := make(chan int, 1)
	go func() {
		response, err := client.do(http.MethodDelete, "/v1/session", nil, true)
		if err != nil {
			closed <- -1
			return
		}
		_ = response.Body.Close()
		closed <- response.StatusCode
	}()
	select {
	case code := <-closed:
		if code != http.StatusNoContent {
			t.Errorf("close session during the claim: status %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Error("closing a session waited behind a claim parked in the keyring (Server.mu held)")
	}
	close(owner.store.release)
	err := <-answered
	if err == nil || !strings.Contains(err.Error(), "status 401") {
		t.Fatalf("a claim whose session closed during it: err=%v, want the session-gone 401", err)
	}
	<-owner.done
	granted, err := fresh.claim(routeOtherHolder)
	if err != nil || !granted.Success {
		t.Fatalf("a lease stayed bound to the closed session: %+v, %v", granted, err)
	}
}
