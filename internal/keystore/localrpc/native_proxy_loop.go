package localrpc

import (
	"io"
	"log"

	"github.com/dragpass/keeper/internal/keystore/dispatch"
)

// nativeProxyLoop serves one Native Messaging client of a proxying Keeper:
// it reads frames from in, forwards each to the owner and writes the answers
// to out in order.
type nativeProxyLoop struct {
	proxy *NativeProxy
	in    io.Reader
	out   io.Writer
	// afterRead runs after a frame was read. Nil outside tests.
	afterRead func()
}

// ServeNativeProxy runs the proxy loop until the client closes its input or
// an answer cannot be written.
func ServeNativeProxy(proxy *NativeProxy, in io.Reader, out io.Writer) {
	(&nativeProxyLoop{proxy: proxy, in: in, out: out}).run()
}

func (l *nativeProxyLoop) run() {
	msgr := dispatch.NewMessenger(l.in, l.out, nil)
	for {
		message, err := msgr.ReadMessage()
		if err == io.EOF {
			return
		}
		if err != nil {
			log.Printf("Native Messaging proxy could not read a request: %v", err)
			return
		}
		if l.afterRead != nil {
			l.afterRead()
		}
		response, err := l.proxy.Forward(message)
		if err != nil {
			response = NativeProxyFailureResponse(message, err)
		}
		if err := msgr.SendResponse(response); err != nil {
			log.Printf("Native Messaging proxy could not write a response: %v", err)
			return
		}
	}
}
