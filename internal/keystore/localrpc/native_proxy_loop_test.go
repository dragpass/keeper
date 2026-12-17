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

	"github.com/dragpass/keeper/internal/keystore/proto"
)

// queueFixture is a proxy loop in front of an owner that holds the first
// proxied request until the test releases it, so a second frame can queue
// behind a forward in flight.
type queueFixture struct {
	forwarded atomic.Int32
	entered   chan struct{}
	release   chan struct{}
	reads     chan struct{}
	in        *io.PipeWriter
	out       *io.PipeReader
	done      chan struct{}

	clockMu sync.Mutex
	clock   time.Time
}

func newQueueFixture(t *testing.T) *queueFixture {
	t.Helper()
	f := &queueFixture{
		entered: make(chan struct{}, 4),
		release: make(chan struct{}),
		reads:   make(chan struct{}, 4),
		done:    make(chan struct{}),
		clock:   time.Now(),
	}
	secret := testSecret(t)
	server := newTestServerWithSecret(t, secret)
	server.now = time.Now
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server.host = listener.Addr().String()
	var first atomic.Bool
	owner := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/native-proxy/message" {
			f.forwarded.Add(1)
			f.entered <- struct{}{}
			if first.CompareAndSwap(false, true) {
				<-f.release
			}
		}
		server.Handler().ServeHTTP(w, r)
	})}
	go func() { _ = owner.Serve(listener) }()
	t.Cleanup(func() { _ = owner.Close() })

	_, _, proxy, err := acquireNativeOwnerAt(server.host, secret.NativeProxyKey(), time.Second)
	if err != nil || proxy == nil {
		t.Fatalf("acquire: %v", err)
	}
	proxy.now = f.now
	inReader, inWriter := io.Pipe()
	outReader, outWriter := io.Pipe()
	f.in, f.out = inWriter, outReader
	loop := &nativeProxyLoop{proxy: proxy, in: inReader, out: outWriter, afterRead: func() { f.reads <- struct{}{} }}
	go func() {
		defer close(f.done)
		loop.run()
	}()
	t.Cleanup(func() {
		_ = inWriter.Close()
		_ = outReader.Close()
	})
	return f
}

func (f *queueFixture) now() time.Time {
	f.clockMu.Lock()
	defer f.clockMu.Unlock()
	return f.clock
}

func (f *queueFixture) advance(d time.Duration) {
	f.clockMu.Lock()
	defer f.clockMu.Unlock()
	f.clock = f.clock.Add(d)
}

// send writes one frame in the background: an io.Pipe write returns only
// once the loop has read it.
func (f *queueFixture) send(t *testing.T, frame string) {
	t.Helper()
	go func() {
		var length [4]byte
		binary.LittleEndian.PutUint32(length[:], uint32(len(frame)))
		_, _ = f.in.Write(append(length[:], frame...))
	}()
}

func (f *queueFixture) waitRead(t *testing.T, within time.Duration) bool {
	t.Helper()
	select {
	case <-f.reads:
		return true
	case <-time.After(within):
		return false
	}
}

func (f *queueFixture) answer(t *testing.T) proto.BaseResponse {
	t.Helper()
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

// queueBehindForward sends a ping the owner holds, then second, lets the
// clock pass queued while second waits behind the ping, releases the ping and
// returns the answer to second.
func queueBehindForward(t *testing.T, f *queueFixture, second string, queued time.Duration) proto.BaseResponse {
	t.Helper()
	f.send(t, `{"action":"ping","request_id":"q-1"}`)
	if !f.waitRead(t, 5*time.Second) {
		t.Fatal("the first frame was never read")
	}
	select {
	case <-f.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the first frame never reached the owner")
	}
	f.send(t, second)
	// A loop that reads only between forwards does not read second until the
	// first answer is written; give it a bounded chance, then go on.
	f.waitRead(t, time.Second)
	f.advance(queued)
	close(f.release)
	f.answer(t)
	return f.answer(t)
}

// A frame that queued behind a forward in flight for its whole proxy wait is
// not forwarded: its caller's time on this proxy is spent, and the owner
// would otherwise get it with a fresh full wait. It is answered with the
// plain failure, also for a credential sink, because the owner never got it.
func TestNativeProxyDoesNotForwardAFrameThatSpentItsWaitQueued(t *testing.T) {
	for _, tc := range []struct {
		name   string
		frame  string
		queued time.Duration
	}{
		{"ordinary", `{"action":"reset_device_identity","request_id":"q-2","payload":{}}`, nativeProxyTimeout},
		{"credential sink", `{"action":"credential_http_request","request_id":"q-2","payload":{}}`, nativeProxyActionWaits[proto.ActionCredentialHTTPRequest]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newQueueFixture(t)
			got := queueBehindForward(t, f, tc.frame, tc.queued)
			if n := f.forwarded.Load(); n != 1 {
				t.Fatalf("owner received %d frames, want only the first", n)
			}
			if got.Success || got.ErrorCode != "" || got.Error != "Keeper owner request failed" {
				t.Fatalf("answer %+v, want the plain failure", got)
			}
		})
	}
}

// Control: a frame with proxy wait left is forwarded as before.
func TestNativeProxyForwardsAQueuedFrameWithWaitLeft(t *testing.T) {
	for _, tc := range []struct {
		name   string
		frame  string
		queued time.Duration
	}{
		{"ordinary", `{"action":"ping","request_id":"q-2"}`, nativeProxyTimeout - time.Second},
		{"credential sink past the ordinary wait", `{"action":"credential_http_request","request_id":"q-2","payload":{}}`, nativeProxyTimeout + time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newQueueFixture(t)
			queueBehindForward(t, f, tc.frame, tc.queued)
			if n := f.forwarded.Load(); n != 2 {
				t.Fatalf("owner received %d frames, want both", n)
			}
		})
	}
}

// Control: frames read before the client closed its input are all answered,
// in order, before the loop ends.
func TestNativeProxyAnswersQueuedFramesAfterEndOfInput(t *testing.T) {
	f := newQueueFixture(t)
	f.send(t, `{"action":"ping","request_id":"q-1"}`)
	if !f.waitRead(t, 5*time.Second) {
		t.Fatal("the first frame was never read")
	}
	<-f.entered
	f.send(t, `{"action":"ping","request_id":"q-2"}`)
	// A loop that reads ahead has the second frame queued now: end the input
	// while the first is still in flight. A loop that reads only between
	// forwards gets the second frame after the first answer, then the end.
	readAhead := f.waitRead(t, time.Second)
	if readAhead {
		_ = f.in.Close()
	}
	close(f.release)
	first := f.answer(t)
	if !readAhead {
		if !f.waitRead(t, 5*time.Second) {
			t.Fatal("the second frame was never read")
		}
		_ = f.in.Close()
	}
	second := f.answer(t)
	if first.RequestID == second.RequestID {
		t.Fatalf("answers %+v and %+v", first, second)
	}
	select {
	case <-f.done:
	case <-time.After(10 * time.Second):
		t.Fatal("the loop did not end after end of input")
	}
	if n := f.forwarded.Load(); n != 2 {
		t.Fatalf("owner received %d frames, want both", n)
	}
}
