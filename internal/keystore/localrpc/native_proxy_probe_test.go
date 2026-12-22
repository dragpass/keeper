package localrpc

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/proto"
)

// lv210 O6: a proxy finds its owner gone when it forwards a frame. A host
// whose browser sends nothing for a while would leave the address without a
// listener for that long, and the App has no Keeper to call meanwhile. A
// proxy therefore also looks on a timer, and a refused connection starts the
// same owner choice a refused forward starts.

func waitUntil(t *testing.T, what string, within time.Duration, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("%s did not happen within %s", what, within)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestProxyThatForwardsNothingTakesTheAddressWhenItsOwnerExits(t *testing.T) {
	f := newTakeoverFixture(t)
	f.loop.probeEvery = 20 * time.Millisecond
	f.start()
	if resp := f.ask(t, `{"action":"ping","request_id":"before"}`); !resp.Success {
		t.Fatalf("ping through the owner: %+v", resp)
	}

	_ = f.owner.Close()

	// No frame is sent: the timer alone finds the owner gone.
	waitUntil(t, "the takeover", 5*time.Second, func() bool { return f.becameOwner.Load() == 1 })
	if !f.gotListener.Load() {
		t.Fatal("the proxy became an owner without the address")
	}
	if f.served.Load() != 0 {
		t.Fatal("a frame was served although none was sent")
	}

	// Its next frame is served in place.
	resp := f.ask(t, `{"action":"ping","request_id":"after"}`)
	if !resp.Success || resp.RequestID != "after" || resp.Data != "served in place" {
		t.Fatalf("frame after the takeover: %+v", resp)
	}
}

func TestProxyTimerLeavesALiveOwnerAlone(t *testing.T) {
	f := newTakeoverFixture(t)
	f.loop.probeEvery = 5 * time.Millisecond
	f.start()

	time.Sleep(300 * time.Millisecond)

	if f.becameOwner.Load() != 0 {
		t.Fatal("the proxy became an owner while its owner listened")
	}
	if resp := f.ask(t, `{"action":"ping","request_id":"still"}`); !resp.Success || resp.Data == "served in place" {
		t.Fatalf("ping through the live owner: %+v", resp)
	}
}

func TestProxyTimerStopsOnceTheHostServesInPlace(t *testing.T) {
	f := newTakeoverFixture(t)
	f.loop.probeEvery = 5 * time.Millisecond
	taken := make(chan net.Listener, 1)
	inner := f.loop.becomeOwner
	f.loop.becomeOwner = func(listener net.Listener) func([]byte) proto.BaseResponse {
		taken <- listener
		return inner(listener)
	}
	f.start()
	_ = f.owner.Close()
	var listener net.Listener
	select {
	case listener = <-taken:
	case <-time.After(5 * time.Second):
		t.Fatal("the proxy did not take the address")
	}

	// The address refuses connections again. A host that serves in place is
	// an owner: it does not run the owner choice a second time.
	_ = listener.Close()
	time.Sleep(200 * time.Millisecond)

	if got := f.becameOwner.Load(); got != 1 {
		t.Fatalf("the host became an owner %d times", got)
	}
}

func TestProxyWithoutATimerNeverLooks(t *testing.T) {
	f := newTakeoverFixture(t)
	f.start()
	_ = f.owner.Close()

	time.Sleep(200 * time.Millisecond)

	if f.becameOwner.Load() != 0 {
		t.Fatal("a proxy with no timer took the address without a frame")
	}
}

func TestOwnerRefusesOnlyWhenNothingListens(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy := &NativeProxy{address: listener.Addr().String()}
	if proxy.ownerRefuses() {
		t.Fatal("a listening address was reported as refusing")
	}
	_ = listener.Close()
	if !proxy.ownerRefuses() {
		t.Fatal("an address nothing listens on was not reported as refusing")
	}
}

// A host whose browser connection has ended is about to exit. A look that
// fell due while it was busy must not make it take the address first: it
// would prepare an owner's state only to drop it, and the address would be
// free again right after.
func TestProxyWhoseInputEndedDoesNotTakeTheAddressOnAPendingLook(t *testing.T) {
	for round := 0; round < 20; round++ {
		f := newTakeoverFixture(t)
		f.loop.probeEvery = 5 * time.Millisecond
		f.start()

		// The loop answers this frame and then blocks writing the answer,
		// since nothing reads its output yet.
		frame := `{"action":"ping","request_id":"held"}`
		var length [4]byte
		binary.LittleEndian.PutUint32(length[:], uint32(len(frame)))
		if _, err := f.in.Write(append(length[:], frame...)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)

		// Meanwhile the owner exits, the input ends and a look falls due.
		_ = f.owner.Close()
		_ = f.in.Close()
		time.Sleep(20 * time.Millisecond)

		// The answer is read: the loop is free, with the end of input and a
		// look both waiting.
		go func() { _, _ = io.Copy(io.Discard, f.out) }()
		select {
		case <-f.done:
		case <-time.After(5 * time.Second):
			t.Fatal("the loop did not end with its input")
		}
		if got := f.becameOwner.Load(); got != 0 {
			t.Fatalf("round %d: a host whose input had ended took the address", round)
		}
	}
}
