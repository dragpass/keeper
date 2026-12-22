package keystore

import (
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// lv210 O5: a host that is told to end waits for the handler that is running
// and lets no other start, so no request is cut in the middle of its work.
func TestStopAdmittingRequestsWaitsForTheRunningHandlerAndAdmitsNoOther(t *testing.T) {
	app := NewApp(Deps{Store: testdouble.NewMemorySecretStore(), Logger: testdouble.NewMemoryLogger()})

	// A handler is running.
	app.requestMu.Lock()
	stopped := make(chan struct{})
	go func() {
		app.StopAdmittingRequests()
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("the stop returned while a handler was running")
	case <-time.After(100 * time.Millisecond):
	}

	// It finishes.
	app.requestMu.Unlock()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the stop did not return after the handler finished")
	}

	// No other handler starts.
	answered := make(chan struct{})
	go func() {
		app.HandleRequest([]byte(`{"action":"ping","request_id":"late"}`))
		close(answered)
	}()
	select {
	case <-answered:
		t.Fatal("a request was handled after the stop")
	case <-time.After(200 * time.Millisecond):
	}
}
