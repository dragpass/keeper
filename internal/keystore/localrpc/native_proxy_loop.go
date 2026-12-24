package localrpc

import (
	"errors"
	"io"
	"log"
	"net"
	"runtime"
	"sync"
	"time"

	"github.com/dragpass/keeper/internal/keystore/dispatch"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// nativeProxyReadAhead bounds the queue of frames read while a forward is in
// flight; the reader holds one more while the queue is full. A frame beyond
// those waits in the pipe and is stamped when it is read, which
// only understates its wait (today's behavior for that frame). Frames are up
// to dispatch.MaxMessageSize each, so the bound stays small.
const nativeProxyReadAhead = 4

// nativeOwnerProbeInterval is how often a proxy with nothing to forward looks
// whether its owner's address still accepts connections (lv210 O6). It bounds
// how long the address stays without a listener after the owner exits while
// a proxy host runs.
const nativeOwnerProbeInterval = 2 * time.Second

// nativeOwnerProbeTimeout bounds one look. A refusal is immediate on Linux
// and macOS, and a look that waits longer there meets a live owner that is
// not accepting (a full accept queue drops the connection attempt): the
// bound is short, so such an owner does not keep the loop from its frames.
// Windows answers a connection to a port nothing listens on only after its
// own retries, about two seconds, so the bound has to be longer there.
func nativeOwnerProbeTimeout() time.Duration {
	if runtime.GOOS == "windows" {
		return 3 * time.Second
	}
	return 500 * time.Millisecond
}

// errProxyWaitSpent: the frame spent its whole proxy wait queued behind other
// forwards and was not sent. The owner never received it, so the answer is
// the plain failure, never an unknown outcome.
var errProxyWaitSpent = errors.New("native message spent its proxy wait queued; not forwarded")

// errCallerDeadlinePassed: the frame's own caller deadline (lv193) passed
// before it was forwarded. As for errProxyWaitSpent the owner never received
// it.
var errCallerDeadlinePassed = errors.New("native message caller deadline passed; not forwarded")

// nativeProxyLoop serves one Native Messaging client of a proxying Keeper:
// it reads frames from in, forwards each to the owner and writes the answers
// to out in order.
type nativeProxyLoop struct {
	proxy *NativeProxy
	in    io.Reader
	out   io.Writer
	// afterRead runs after a frame was read and stamped. Nil outside tests.
	afterRead func()

	// becomeOwner is how this host stops being a proxy (lv210). It is
	// called once, when the owner is gone and the owner choice made this
	// host the owner (listener is the address it now holds) or left it alone
	// (listener nil: the address is held by something that cannot be
	// proven). It prepares what an owner needs and answers the function
	// that serves a frame in place. Nil keeps the host a proxy for life.
	becomeOwner func(listener net.Listener) func(message []byte) proto.BaseResponse
	// serve is set once this host serves its frames in place.
	serve func(message []byte) proto.BaseResponse
	// busy is held from the handling of a frame served in place until its
	// answer is written, so whoever ends the host (SIGTERM, lv210) can wait
	// for that frame. A forwarded frame does not hold it: a proxy has
	// nothing of its own in flight. Nil outside a real host.
	busy sync.Locker
	// holding reports that this goroutine holds busy for the current frame.
	holding bool
	// reacquireWait bounds the owner choice; zero means nativeOwnerWait.
	reacquireWait time.Duration
	// beforeReacquire runs before the owner choice. Nil outside tests.
	beforeReacquire func()
	// probeEvery is how often a proxy that has no frame to forward looks
	// whether its owner's address still accepts connections (lv210 O6).
	// Zero never looks.
	probeEvery time.Duration
}

// queuedFrame is a frame, or the read error that ended the input, with the
// time it was read.
type queuedFrame struct {
	message []byte
	read    time.Time
	err     error
	// deadline is the frame's caller deadline on the proxy's clock, zero when
	// it carries none (proto.CallerDeadline, lv193).
	deadline time.Time
}

// ServeNativeProxy runs the proxy loop until the client closes its input or
// an answer cannot be written. becomeOwner (see nativeProxyLoop) lets the
// host take over when its owner is gone; the loop keeps reading the same
// input, so no frame is lost in the change. The host finds its owner gone
// when it forwards a frame, and by looking every nativeOwnerProbeInterval
// while it has none.
func ServeNativeProxy(proxy *NativeProxy, in io.Reader, out io.Writer,
	becomeOwner func(listener net.Listener) func(message []byte) proto.BaseResponse, busy sync.Locker) {
	(&nativeProxyLoop{proxy: proxy, in: in, out: out, becomeOwner: becomeOwner, busy: busy,
		probeEvery: nativeOwnerProbeInterval}).run()
}

func (l *nativeProxyLoop) run() {
	msgr := dispatch.NewMessenger(l.in, l.out, nil)
	// Frames are read while a forward is in flight so that each one's proxy
	// wait counts from when it was read, not from when the previous answer
	// was written: a client's time on this proxy is not reset by queueing.
	queue := make(chan queuedFrame, nativeProxyReadAhead)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		defer close(queue)
		for {
			message, err := msgr.ReadMessage()
			frame := queuedFrame{message: message, read: l.proxy.now(), err: err}
			if err == nil {
				if deadline, ok := proto.CallerDeadline(message, frame.read); ok {
					frame.deadline = deadline
				}
			}
			if err == nil && l.afterRead != nil {
				l.afterRead()
			}
			select {
			case queue <- frame:
			case <-stop:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	// The timer runs on this goroutine, between frames: a look and the owner
	// choice it may start never run beside a forward or a frame served in
	// place. Of the ticks that fall due during a frame the ticker keeps one,
	// so a look follows a frame that took longer than the interval.
	var look <-chan time.Time
	if l.probeEvery > 0 && l.becomeOwner != nil {
		ticker := time.NewTicker(l.probeEvery)
		defer ticker.Stop()
		look = ticker.C
	}
	// handle answers one queued frame; false ends the loop.
	handle := func(frame queuedFrame, open bool) bool {
		if !open || frame.err == io.EOF {
			log.Printf("Chrome extension closed the connection")
			return false
		}
		if frame.err != nil {
			log.Printf("Native Messaging proxy could not read a request: %v", frame.err)
			return false
		}
		response := l.answer(frame)
		err := msgr.SendResponse(response)
		l.release()
		if err != nil {
			log.Printf("Chrome extension closed the connection: the proxy could not write an answer: %v", err)
			return false
		}
		return true
	}
	for {
		var frame queuedFrame
		var open, queued bool
		select {
		case frame, open = <-queue:
			queued = true
		case <-look:
			// What was read comes first: a frame's forward meets a refusal
			// itself, and a host whose input has ended must not take the
			// address on its way out.
			select {
			case frame, open = <-queue:
				queued = true
			default:
				l.lookForOwner()
			}
		}
		if queued && !handle(frame, open) {
			return
		}
		if l.serve != nil {
			// An owner has no owner to look for.
			look = nil
		}
	}
}

// lookForOwner is the timer's turn of a proxy (lv210 O6): when the owner's
// address refuses a connection, it runs the owner choice a refused forward
// runs. There is no frame here, so a host that takes over serves its next
// one in place and holds no busy lock until then.
func (l *nativeProxyLoop) lookForOwner() {
	if l.serve != nil || !l.proxy.ownerRefuses() {
		return
	}
	l.takeOver()
}

// answer serves a frame in place once this host has stopped being a proxy,
// and forwards it otherwise. A forward that the owner's address refused was
// never sent, so the owner choice is run again and the same frame is then
// served in place or forwarded to the owner that holds the address now. A
// choice that could not be made fails that frame only.
func (l *nativeProxyLoop) answer(frame queuedFrame) proto.BaseResponse {
	if l.serve != nil {
		return l.serveInPlace(frame)
	}
	response, err := l.forward(frame)
	if errors.Is(err, errOwnerUnreachable) && l.becomeOwner != nil {
		switch l.takeOver() {
		case takeOverServes:
			return l.serveInPlace(frame)
		case takeOverProxies:
			response, err = l.forward(frame)
		case takeOverUndecided:
		}
	}
	if err != nil {
		return NativeProxyFailureResponse(frame.message, err)
	}
	return response
}

// serveInPlace runs a frame in this process with the bound a forwarded
// frame has: one that spent its whole proxy wait queued, or whose caller
// deadline passed, is not run.
func (l *nativeProxyLoop) serveInPlace(frame queuedFrame) proto.BaseResponse {
	if err := l.spent(frame); err != nil {
		return NativeProxyFailureResponse(frame.message, err)
	}
	if l.busy != nil && !l.holding {
		l.busy.Lock()
		l.holding = true
	}
	return l.serve(frame.message)
}

// release ends the hold serveInPlace took for the frame whose answer was
// just written.
func (l *nativeProxyLoop) release() {
	if l.holding {
		l.holding = false
		l.busy.Unlock()
	}
}

type takeOverResult int

const (
	// takeOverServes: this host serves its frames in place from now on.
	takeOverServes takeOverResult = iota
	// takeOverProxies: another proven owner holds the address and the proxy
	// is addressed to it.
	takeOverProxies
	// takeOverUndecided: the address is held and its holder did not answer
	// in time. Nothing changed.
	takeOverUndecided
)

// takeOver runs the owner choice for a proxy whose owner's address refused
// the connection.
func (l *nativeProxyLoop) takeOver() takeOverResult {
	if l.beforeReacquire != nil {
		l.beforeReacquire()
	}
	wait := l.reacquireWait
	if wait <= 0 {
		wait = nativeOwnerWait
	}
	role, listener, decided := l.proxy.reacquire(wait)
	if !decided {
		log.Printf("The local Keeper owner is gone and the host that holds its address did not answer in time; this host stays a proxy")
		return takeOverUndecided
	}
	if role == RoleProxy {
		return takeOverProxies
	}
	if role == RoleOwner {
		log.Printf("The local Keeper owner is gone; this host took its address")
	} else {
		log.Printf("The local Keeper owner is gone and its address is held by an owner that could not be proven; this host serves alone")
	}
	l.serve = l.becomeOwner(listener)
	return takeOverServes
}

// forward sends a frame unless it already spent its whole proxy wait queued.
// A frame with wait left gets the full wait for its answer, as before: the
// owner may already run it, and a shorter wait would only lose its answer.
// A frame whose caller deadline passed is not sent either; the deadline
// never lengthens the proxy wait.
func (l *nativeProxyLoop) forward(frame queuedFrame) (proto.BaseResponse, error) {
	if err := l.spent(frame); err != nil {
		return proto.BaseResponse{}, err
	}
	return l.proxy.Forward(frame.message)
}

// spent reports why a frame is not run any more: its proxy wait or its
// caller deadline passed while it queued.
func (l *nativeProxyLoop) spent(frame queuedFrame) error {
	now := l.proxy.now()
	if now.Sub(frame.read) >= nativeProxyWait(frame.message) {
		return errProxyWaitSpent
	}
	if !frame.deadline.IsZero() && !now.Before(frame.deadline) {
		return errCallerDeadlinePassed
	}
	return nil
}
