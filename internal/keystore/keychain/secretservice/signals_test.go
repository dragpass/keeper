package secretservice

import (
	"testing"
	"time"

	dbus "github.com/godbus/dbus/v5"
)

// B1(b): godbus closes a signal channel when its connection closes. The
// forwarder then closes its output and returns instead of spinning on the
// closed channel.
func TestForwardPromptSignalsEndsWhenTheConnectionCloses(t *testing.T) {
	raw := make(chan *dbus.Signal, 1)
	out := make(chan PromptCompleted, 1)
	quit := make(chan struct{})
	done := make(chan struct{})
	go func() {
		forwardPromptSignals(raw, out, quit)
		close(done)
	}()
	raw <- &dbus.Signal{Path: "/p/1", Name: "org.freedesktop.Secret.Prompt.Completed", Body: []any{true, dbus.MakeVariant("")}}
	if got := <-out; got.Path != "/p/1" || !got.Dismissed {
		t.Fatalf("forwarded %+v", got)
	}
	close(raw)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		close(quit)
		t.Fatal("the forwarder kept running on a closed signal channel")
	}
	if _, ok := <-out; ok {
		t.Fatal("the output channel stayed open after the connection closed")
	}
}
