package localrpc

import (
	"errors"
	"io"
	"log"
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
// an answer cannot be written.
func ServeNativeProxy(proxy *NativeProxy, in io.Reader, out io.Writer) {
	(&nativeProxyLoop{proxy: proxy, in: in, out: out}).run()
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
	for frame := range queue {
		if frame.err == io.EOF {
			return
		}
		if frame.err != nil {
			log.Printf("Native Messaging proxy could not read a request: %v", frame.err)
			return
		}
		response, err := l.forward(frame)
		if err != nil {
			response = NativeProxyFailureResponse(frame.message, err)
		}
		if err := msgr.SendResponse(response); err != nil {
			log.Printf("Native Messaging proxy could not write a response: %v", err)
			return
		}
	}
}

// forward sends a frame unless it already spent its whole proxy wait queued.
// A frame with wait left gets the full wait for its answer, as before: the
// owner may already run it, and a shorter wait would only lose its answer.
// A frame whose caller deadline passed is not sent either; the deadline
// never lengthens the proxy wait.
func (l *nativeProxyLoop) forward(frame queuedFrame) (proto.BaseResponse, error) {
	now := l.proxy.now()
	if now.Sub(frame.read) >= nativeProxyWait(frame.message) {
		return proto.BaseResponse{}, errProxyWaitSpent
	}
	if !frame.deadline.IsZero() && !now.Before(frame.deadline) {
		return proto.BaseResponse{}, errCallerDeadlinePassed
	}
	return l.proxy.Forward(frame.message)
}
