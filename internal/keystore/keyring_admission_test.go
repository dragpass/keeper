package keystore

import (
	"context"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// unlockingStore is a memory store with the optional keychain.Unlocker. Its
// first EnsureUnlocked, once armed, blocks until the request's wait ends or
// the test releases it: the stand-in for an unlock prompt nobody answers.
// Later calls find the keyring unlocked.
type unlockingStore struct {
	*testdouble.MemorySecretStore
	armed    atomic.Bool
	entered  chan struct{}
	release  chan struct{}
	mu       sync.Mutex
	waits    []time.Duration // how long each EnsureUnlocked may wait, from its ctx
	unlocks  atomic.Int32
	writes   atomic.Int32
	readsIn  atomic.Int32
	heldLock atomic.Bool
}

func newUnlockingStore() *unlockingStore {
	return &unlockingStore{
		MemorySecretStore: testdouble.NewMemorySecretStore(),
		entered:           make(chan struct{}),
		release:           make(chan struct{}),
	}
}

func (s *unlockingStore) EnsureUnlocked(ctx context.Context) error {
	s.unlocks.Add(1)
	s.mu.Lock()
	if d, ok := ctx.Deadline(); ok {
		s.waits = append(s.waits, time.Until(d))
	} else {
		s.waits = append(s.waits, -1)
	}
	s.mu.Unlock()
	if !s.armed.CompareAndSwap(true, false) {
		return nil
	}
	close(s.entered)
	select {
	case <-s.release:
		return nil
	case <-ctx.Done():
		return keychain.ErrKeyringLocked
	}
}

func (s *unlockingStore) lastWait() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.waits[len(s.waits)-1]
}

func (s *unlockingStore) Get(service, account string) (string, error) {
	s.readsIn.Add(1)
	return s.MemorySecretStore.Get(service, account)
}

func (s *unlockingStore) Set(service, account, value string) error {
	s.writes.Add(1)
	return s.MemorySecretStore.Set(service, account, value)
}

func (s *unlockingStore) Delete(service, account string) error {
	s.writes.Add(1)
	return s.MemorySecretStore.Delete(service, account)
}

var _ keychain.Unlocker = (*unlockingStore)(nil)

// lv175 step 7: a request waiting for the keyring to be unlocked waits
// before App.requestMu. Another request runs meanwhile; the waiting one
// answers keyring_locked at its deadline minus 1 s and runs nothing.
func TestRequestWaitingForUnlockDoesNotHoldTheRequestLock(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	store := newUnlockingStore()
	logs := testdouble.NewMemoryLogger()
	app := NewApp(Deps{Store: store, Logger: logs, Clock: func() time.Time { return now }})

	store.armed.Store(true)
	deadline := now.Add(1500 * time.Millisecond).UnixMilli()
	answerA := make(chan proto.BaseResponse, 1)
	go func() {
		answerA <- app.HandleRequest([]byte(`{"action":"device_id_ensure","request_id":"a","deadline_unix_ms":` +
			strconv.FormatInt(deadline, 10) + `,"payload":{}}`))
	}()
	select {
	case <-store.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("request A never asked for the keyring to be unlocked")
	}
	if wait := store.lastWait(); wait <= 0 || wait > 500*time.Millisecond {
		t.Errorf("request A may wait %s for the unlock, want its remaining 1.5 s minus 1 s", wait)
	}

	answerB := make(chan proto.BaseResponse, 1)
	go func() { answerB <- app.HandleRequest([]byte(`{"action":"ping","request_id":"b"}`)) }()
	select {
	case resp := <-answerB:
		if !resp.Success {
			t.Errorf("request B: %+v", resp)
		}
	case resp := <-answerA:
		t.Fatalf("request A answered (%+v) before request B could run: A held the request lock", resp)
	case <-time.After(5 * time.Second):
		t.Fatal("request B waited behind request A's unlock wait (requestMu held)")
	}

	resp := <-answerA
	if resp.Success || resp.ErrorCode != "keyring_locked" || resp.RequestID != "a" {
		t.Fatalf("request A after its unlock wait: %+v, want keyring_locked for request a", resp)
	}
	if n := store.writes.Load(); n != 0 {
		t.Fatalf("request A ran: %d keychain write(s)", n)
	}
	if !logs.Contains("action refused before dispatch: device_id_ensure code=keyring_locked") {
		t.Fatalf("no refusal logged: %v", logs.Messages())
	}
}

// Q2: the unlock wait is the request's remaining deadline minus 1 s, or
// 30 s for a stdio frame without a deadline.
func TestUnlockWaitFollowsTheRequestDeadline(t *testing.T) {
	store := newUnlockingStore()
	app := NewApp(Deps{Store: store, Logger: testdouble.NewMemoryLogger()})

	// An action that reads the keyring; ping skips the wait (lv197).
	app.HandleRequest([]byte(`{"action":"getpublickey"}`))
	if wait := store.lastWait(); wait < 29*time.Second || wait > 30*time.Second {
		t.Errorf("stdio frame without a deadline may wait %s, want 30 s", wait)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	app.HandleAppRequest(ctx, "s", "", []byte(`{"action":"getpublickey"}`))
	if wait := store.lastWait(); wait < 6*time.Second || wait > 7*time.Second {
		t.Errorf("App request with 8 s left may wait %s, want 7 s", wait)
	}

	steps := func(run func([]byte) proto.BaseResponse) (proto.BaseResponse, error) {
		return run([]byte(`{"action":"ping"}`)), nil
	}
	before := store.unlocks.Load()
	if _, err := app.HandleAppSteps(ctx, "s", "", steps); err != nil {
		t.Fatal(err)
	}
	if store.unlocks.Load() == before {
		t.Error("a composed App route did not ask for the keyring to be unlocked first")
	}
}

// lv175 N2: a frame whose caller deadline passed while it waited for the
// unlock answers the caller-gone refusal (lv193), not keyring_locked.
func TestFramePastItsDeadlineDuringTheUnlockWaitIsCallerGone(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	store := newUnlockingStore()
	app := NewApp(Deps{Store: store, Logger: testdouble.NewMemoryLogger(), Clock: func() time.Time { return now }})
	store.armed.Store(true)
	resp := app.HandleRequest([]byte(`{"action":"device_id_ensure","request_id":"late","deadline_unix_ms":` +
		strconv.FormatInt(now.Add(-time.Millisecond).UnixMilli(), 10) + `,"payload":{}}`))
	if resp.Success || !errs.IsCallerGone(resp) {
		t.Fatalf("frame past its deadline after the unlock wait: %+v, want the caller-gone refusal", resp)
	}
	if n := store.writes.Load(); n != 0 {
		t.Fatalf("the refused frame wrote %d time(s)", n)
	}
}
