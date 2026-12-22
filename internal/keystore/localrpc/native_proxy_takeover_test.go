package localrpc

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/localsecret"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// lv210: a Chrome-launched host that started while another host held the
// local address is a proxy for its whole life. When that owner exits, the
// address is free and nothing serves the App until some later host starts.
// A proxy that finds its owner gone runs the owner choice again: it takes
// the address and serves in place, or proves and uses whoever holds it now.

// takeoverFixture is a proxy loop whose owner the test can stop.
type takeoverFixture struct {
	secret  localsecret.Secret
	address string
	owner   *http.Server
	in      *io.PipeWriter
	out     *io.PipeReader
	loop    *nativeProxyLoop
	done    chan struct{}

	becameOwner atomic.Int32
	gotListener atomic.Bool
	served      atomic.Int32
}

func newTakeoverFixture(t *testing.T) *takeoverFixture {
	t.Helper()
	f := &takeoverFixture{secret: testSecret(t), done: make(chan struct{})}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.address = listener.Addr().String()
	f.owner = f.serve(t, listener)

	_, _, proxy, err := acquireNativeOwnerAt(f.address, f.secret.NativeProxyKey(), time.Second)
	if err != nil || proxy == nil {
		t.Fatalf("acquire: %v", err)
	}
	inReader, inWriter := io.Pipe()
	outReader, outWriter := io.Pipe()
	f.in, f.out = inWriter, outReader
	f.loop = &nativeProxyLoop{proxy: proxy, in: inReader, out: outWriter, reacquireWait: time.Second}
	f.loop.becomeOwner = func(listener net.Listener) func([]byte) proto.BaseResponse {
		f.becameOwner.Add(1)
		if listener != nil {
			f.gotListener.Store(true)
			t.Cleanup(func() { _ = listener.Close() })
		}
		return func(message []byte) proto.BaseResponse {
			f.served.Add(1)
			var frame proto.BaseRequest
			_ = json.Unmarshal(message, &frame)
			return proto.BaseResponse{Success: true, RequestID: frame.RequestID, Data: "served in place"}
		}
	}
	t.Cleanup(func() {
		_ = inWriter.Close()
		_ = outReader.Close()
	})
	return f
}

// serve runs a real owner on listener and returns its HTTP server.
func (f *takeoverFixture) serve(t *testing.T, listener net.Listener) *http.Server {
	t.Helper()
	server := newTestServerWithSecret(t, f.secret)
	server.now = time.Now
	server.host = listener.Addr().String()
	owner := &http.Server{Handler: server.Handler()}
	go func() { _ = owner.Serve(listener) }()
	t.Cleanup(func() { _ = owner.Close() })
	return owner
}

func (f *takeoverFixture) start() {
	go func() {
		defer close(f.done)
		f.loop.run()
	}()
}

func (f *takeoverFixture) ask(t *testing.T, frame string) proto.BaseResponse {
	t.Helper()
	go func() {
		var length [4]byte
		binary.LittleEndian.PutUint32(length[:], uint32(len(frame)))
		_, _ = f.in.Write(append(length[:], frame...))
	}()
	answers := make(chan proto.BaseResponse, 1)
	go func() {
		var length uint32
		if binary.Read(f.out, binary.LittleEndian, &length) != nil {
			return
		}
		body := make([]byte, length)
		if _, err := io.ReadFull(f.out, body); err != nil {
			return
		}
		var response proto.BaseResponse
		if json.Unmarshal(body, &response) == nil {
			answers <- response
		}
	}()
	select {
	case response := <-answers:
		return response
	case <-time.After(20 * time.Second):
		t.Fatal("the proxy loop wrote no answer")
		return proto.BaseResponse{}
	}
}

func TestProxyWhoseOwnerIsGoneTakesTheAddressAndServesInPlace(t *testing.T) {
	f := newTakeoverFixture(t)
	f.start()
	if resp := f.ask(t, `{"action":"ping","request_id":"before"}`); !resp.Success {
		t.Fatalf("ping through the owner: %+v", resp)
	}
	if f.becameOwner.Load() != 0 {
		t.Fatal("the proxy became an owner while its owner answered")
	}

	_ = f.owner.Close()

	// The frame that finds the owner gone was never sent to it, so it is
	// served in place, not failed.
	resp := f.ask(t, `{"action":"ping","request_id":"gone"}`)
	if !resp.Success || resp.RequestID != "gone" || resp.Data != "served in place" {
		t.Fatalf("frame that found the owner gone: %+v, want it served in place", resp)
	}
	if f.becameOwner.Load() != 1 || !f.gotListener.Load() {
		t.Fatalf("became owner %d time(s), listener %v; want once, with the address", f.becameOwner.Load(), f.gotListener.Load())
	}

	// Every later frame is served in place too, without another choice.
	if resp := f.ask(t, `{"action":"ping","request_id":"after"}`); resp.Data != "served in place" {
		t.Fatalf("later frame: %+v", resp)
	}
	if f.becameOwner.Load() != 1 || f.served.Load() != 2 {
		t.Fatalf("became owner %d time(s), served %d frame(s); want 1 and 2", f.becameOwner.Load(), f.served.Load())
	}
}

func TestProxyWhoseOwnerIsGoneUsesTheHostThatTookTheAddressFirst(t *testing.T) {
	f := newTakeoverFixture(t)
	_ = f.owner.Close()
	// Another host wins the address before this proxy looks.
	f.loop.beforeReacquire = func() {
		listener, err := net.Listen("tcp4", f.address)
		if err != nil {
			t.Errorf("the second owner could not take the address: %v", err)
			return
		}
		f.serve(t, listener)
	}
	f.start()

	resp := f.ask(t, `{"action":"ping","request_id":"raced"}`)
	if !resp.Success || resp.RequestID != "raced" || resp.Data == "served in place" {
		t.Fatalf("frame after another host took the address: %+v, want it answered by that owner", resp)
	}
	if f.becameOwner.Load() != 0 {
		t.Fatal("the proxy became an owner although another host holds the address")
	}
}

func TestProxyWhoseOwnerIsGoneServesItsOwnStdioWhenTheNewHolderCannotBeProven(t *testing.T) {
	f := newTakeoverFixture(t)
	_ = f.owner.Close()
	// Something that cannot prove the local secret holds the address now.
	f.loop.beforeReacquire = func() {
		listener, err := net.Listen("tcp4", f.address)
		if err != nil {
			t.Errorf("the squatter could not take the address: %v", err)
			return
		}
		squatter := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		})}
		go func() { _ = squatter.Serve(listener) }()
		t.Cleanup(func() { _ = squatter.Close() })
	}
	f.start()

	resp := f.ask(t, `{"action":"ping","request_id":"alone"}`)
	if !resp.Success || resp.Data != "served in place" {
		t.Fatalf("frame with an unproven holder: %+v, want it served in place", resp)
	}
	if f.becameOwner.Load() != 1 || f.gotListener.Load() {
		t.Fatalf("became owner %d time(s), listener %v; want once, without the address", f.becameOwner.Load(), f.gotListener.Load())
	}
}

// A holder that is there but does not answer in time is not "gone" and not
// "unproven": it may be the proven owner, busy or slow to start. Serving
// alone then would split the state for the rest of this host's life, so the
// host stays a proxy, fails that frame, and looks again at the next one.
func TestProxyStaysAProxyWhenTheHolderDoesNotAnswerInTime(t *testing.T) {
	f := newTakeoverFixture(t)
	f.loop.reacquireWait = 300 * time.Millisecond
	_ = f.owner.Close()
	var silent net.Listener
	f.loop.beforeReacquire = func() {
		if silent != nil {
			return
		}
		listener, err := net.Listen("tcp4", f.address)
		if err != nil {
			t.Errorf("the silent holder could not take the address: %v", err)
			return
		}
		// Connections are accepted by the kernel and never answered.
		silent = listener
	}
	f.start()

	if resp := f.ask(t, `{"action":"ping","request_id":"undecided"}`); resp.Success {
		t.Fatalf("frame with a holder that does not answer: %+v, want the failure", resp)
	}
	if f.becameOwner.Load() != 0 {
		t.Fatal("the proxy stopped being a proxy although the holder only did not answer in time")
	}

	// The holder turns out to be a real owner: the next frame reaches it.
	_ = silent.Close()
	listener, err := net.Listen("tcp4", f.address)
	if err != nil {
		t.Fatal(err)
	}
	f.serve(t, listener)
	resp := f.ask(t, `{"action":"ping","request_id":"later"}`)
	if !resp.Success || resp.RequestID != "later" || resp.Data == "served in place" {
		t.Fatalf("frame after the owner answers again: %+v, want it answered by that owner", resp)
	}
	if f.becameOwner.Load() != 0 {
		t.Fatal("the proxy became an owner although another host holds the address")
	}
}

// A frame served in place keeps the bound a forwarded frame has: one that
// spent its whole proxy wait queued, or whose caller deadline passed, is not
// run.
func TestFrameServedInPlaceKeepsTheProxyWaitBound(t *testing.T) {
	served := 0
	now := time.Unix(1_800_000_000, 0)
	loop := &nativeProxyLoop{
		proxy: &NativeProxy{now: func() time.Time { return now }},
		serve: func([]byte) proto.BaseResponse {
			served++
			return proto.BaseResponse{Success: true}
		},
	}
	frame := []byte(`{"action":"ping","request_id":"q"}`)

	if resp := loop.answer(queuedFrame{message: frame, read: now}); !resp.Success || served != 1 {
		t.Fatalf("a fresh frame: %+v, served %d", resp, served)
	}
	if resp := loop.answer(queuedFrame{message: frame, read: now.Add(-nativeProxyWait(frame))}); resp.Success || served != 1 {
		t.Fatalf("a frame that spent its wait queued: %+v, served %d; want it refused and not run", resp, served)
	}
	if resp := loop.answer(queuedFrame{message: frame, read: now, deadline: now}); resp.Success || served != 1 {
		t.Fatalf("a frame whose caller deadline passed: %+v, served %d; want it refused and not run", resp, served)
	}
}

// A proxy that was given no way to become an owner behaves as before: the
// frame fails and nothing else changes.
func TestProxyWithoutATakeoverAnswersTheFailureAsBefore(t *testing.T) {
	f := newTakeoverFixture(t)
	f.loop.becomeOwner = nil
	_ = f.owner.Close()
	f.start()

	if resp := f.ask(t, `{"action":"ping","request_id":"plain"}`); resp.Success {
		t.Fatalf("frame with the owner gone and no takeover: %+v, want the failure", resp)
	}
}

// lv210 O4: the failure of a frame that no Keeper owner could be reached for
// carries its own code and the frame's request id, so a client can wait for
// an owner instead of going on as if Keeper had refused. Every other proxy
// failure keeps the plain answer.
func TestProxyFailureForAnUnreachableOwnerCarriesItsCode(t *testing.T) {
	frame := []byte(`{"action":"device_account_status","request_id":"r-1"}`)

	got := NativeProxyFailureResponse(frame, errOwnerUnreachable)
	if got.Success || got.ErrorCode != "owner_unavailable" || got.RequestID != "r-1" {
		t.Fatalf("unreachable owner: %+v, want owner_unavailable under the request id", got)
	}
	if got.Error != "Keeper owner request failed" {
		t.Fatalf("unreachable owner: error text %q changed", got.Error)
	}

	for name, err := range map[string]error{
		"proxy wait spent":       errProxyWaitSpent,
		"caller deadline passed": errCallerDeadlinePassed,
		"an unknown outcome":     ErrOwnerOutcomeUnknown,
	} {
		if got := NativeProxyFailureResponse(frame, err); got.ErrorCode == "owner_unavailable" {
			t.Errorf("%s was answered owner_unavailable", name)
		}
	}
}

// Through the loop: the holder does not answer, the host stays a proxy and
// the frame is answered with the code.
func TestProxyAnswersTheCodeWhenTheOwnerChoiceCouldNotBeMade(t *testing.T) {
	f := newTakeoverFixture(t)
	f.loop.reacquireWait = 300 * time.Millisecond
	_ = f.owner.Close()
	f.loop.beforeReacquire = func() {
		listener, err := net.Listen("tcp4", f.address)
		if err != nil {
			return
		}
		t.Cleanup(func() { _ = listener.Close() })
	}
	f.start()

	resp := f.ask(t, `{"action":"ping","request_id":"coded"}`)
	if resp.Success || resp.ErrorCode != "owner_unavailable" || resp.RequestID != "coded" {
		t.Fatalf("frame with no owner reachable: %+v, want owner_unavailable", resp)
	}
}

// lv210 O5: a frame served in place holds the host's busy lock from its
// handling until its answer is written, so a host told to end can wait for
// it. A frame that is only forwarded holds nothing.
func TestFrameServedInPlaceHoldsBusyUntilItsAnswerIsWritten(t *testing.T) {
	f := newTakeoverFixture(t)
	var busy sync.Mutex
	f.loop.busy = &busy
	heldWhileServing := make(chan bool, 4)
	becomeOwner := f.loop.becomeOwner
	f.loop.becomeOwner = func(listener net.Listener) func([]byte) proto.BaseResponse {
		serve := becomeOwner(listener)
		return func(message []byte) proto.BaseResponse {
			heldWhileServing <- !busy.TryLock()
			return serve(message)
		}
	}
	f.start()

	// Forwarded to the owner: nothing is held.
	if resp := f.ask(t, `{"action":"ping","request_id":"fwd"}`); !resp.Success {
		t.Fatalf("forwarded frame: %+v", resp)
	}
	if !busy.TryLock() {
		t.Fatal("a forwarded frame left the busy lock held")
	}
	busy.Unlock()

	_ = f.owner.Close()
	for _, id := range []string{"takes-over", "after"} {
		if resp := f.ask(t, `{"action":"ping","request_id":"`+id+`"}`); resp.Data != "served in place" {
			t.Fatalf("frame %s: %+v, want it served in place", id, resp)
		}
		if held := <-heldWhileServing; !held {
			t.Fatalf("frame %s was served in place without the busy lock", id)
		}
	}
	// Released once the answer was written.
	deadline := time.Now().Add(2 * time.Second)
	for !busy.TryLock() {
		if time.Now().After(deadline) {
			t.Fatal("the busy lock stayed held after the answer was written")
		}
		time.Sleep(10 * time.Millisecond)
	}
	busy.Unlock()
}
