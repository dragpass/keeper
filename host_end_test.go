package main

import (
	"sync"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// heldStore answers its first read only when released, so a request that
// reads it is a handler that is still running.
type heldStore struct {
	*testdouble.MemorySecretStore
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *heldStore) Get(service, account string) (string, error) {
	s.once.Do(func() {
		close(s.entered)
		<-s.release
	})
	return s.MemorySecretStore.Get(service, account)
}

// lv216: a host whose Native Messaging connection closed (the end of its
// input, or an answer it could not write) ends as it does on SIGTERM. A
// handler still running for the App finishes first; the host used to
// return from main beside it and cut it where it was.
func TestHostWhoseConnectionClosedWaitsForTheRunningHandler(t *testing.T) {
	store := &heldStore{
		MemorySecretStore: testdouble.NewMemorySecretStore(),
		entered:           make(chan struct{}),
		release:           make(chan struct{}),
	}
	app := keystore.NewApp(keystore.Deps{Store: store, Logger: testdouble.NewMemoryLogger()})
	processApp.Store(app)
	t.Cleanup(func() { processApp.Store(nil) })

	handled := make(chan struct{})
	go func() {
		app.HandleRequest([]byte(`{"action":"request_key_status","request_id":"running"}`))
		close(handled)
	}()
	select {
	case <-store.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the handler never read the store")
	}

	finished := make(chan struct{})
	go func() {
		finishAdmittedWork()
		close(finished)
	}()
	select {
	case <-finished:
		t.Fatal("the host went on to exit while a handler was running")
	case <-time.After(100 * time.Millisecond):
	}

	close(store.release)
	select {
	case <-handled:
	case <-time.After(5 * time.Second):
		t.Fatal("the handler did not finish")
	}
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("the host did not go on after the handler finished")
	}
}

// A proxy has no process App: there is nothing to wait for.
func TestHostWithoutAProcessAppHasNothingToWaitFor(t *testing.T) {
	processApp.Store(nil)
	finished := make(chan struct{})
	go func() {
		finishAdmittedWork()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("a host without a process App waited")
	}
}
