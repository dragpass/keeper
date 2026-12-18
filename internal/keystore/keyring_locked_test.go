package keystore

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/chatstate"
	"github.com/dragpass/keeper/internal/keystore/handlers"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// lockedKeyringStore answers every call the way the Linux store does while
// the login collection is locked (lv175): ErrKeyringLocked, never "not
// found". It counts the writes that reached it.
type lockedKeyringStore struct {
	*testdouble.MemorySecretStore
	err    error
	writes atomic.Int32
}

func newLockedKeyringStore(err error) *lockedKeyringStore {
	return &lockedKeyringStore{MemorySecretStore: testdouble.NewMemorySecretStore(), err: err}
}

func (s *lockedKeyringStore) Get(string, string) (string, error) { return "", s.err }

func (s *lockedKeyringStore) Set(string, string, string) error {
	s.writes.Add(1)
	return s.err
}

func (s *lockedKeyringStore) Delete(string, string) error {
	s.writes.Add(1)
	return s.err
}

// lv175 step 6: neither keyring failure is "item absent". A caller that read
// a locked keyring as absent would mint a replacement key or reset its state.
func TestKeyringLockedIsNeverSecretNotFound(t *testing.T) {
	for _, sentinel := range []error{keychain.ErrKeyringLocked, keychain.ErrKeyringOutcomeUnknown} {
		if errors.Is(sentinel, keychain.ErrSecretNotFound) {
			t.Fatalf("%v matches ErrSecretNotFound", sentinel)
		}
	}
	if errors.Is(keychain.ErrKeyringLocked, keychain.ErrKeyringOutcomeUnknown) || errors.Is(keychain.ErrKeyringOutcomeUnknown, keychain.ErrKeyringLocked) {
		t.Fatal("the two keyring sentinels match each other")
	}
}

func TestCreateIfAbsentCallersFailOnALockedKeyring(t *testing.T) {
	for _, sentinel := range []error{keychain.ErrKeyringLocked, keychain.ErrKeyringOutcomeUnknown} {
		t.Run(sentinel.Error(), func(t *testing.T) {
			t.Setenv(chatstate.RootEnvVar, filepath.Join(t.TempDir(), "chat-state"))

			store := newLockedKeyringStore(sentinel)
			if state, err := keychain.ReadChatLogin(store); err == nil {
				t.Errorf("ReadChatLogin on a locked keyring answered an empty state: %+v", state)
			}

			minted := false
			if _, err := keychain.EnsureDeviceKey(store, func() (string, error) { minted = true; return "k", nil }); err == nil || minted {
				t.Errorf("EnsureDeviceKey on a locked keyring: err=%v minted=%v", err, minted)
			}

			if _, err := chatstate.Open(store, "22222222-2222-4222-8222-222222222222"); err == nil {
				t.Error("chat state Open on a locked keyring minted a seal key")
			}

			app := NewApp(Deps{Store: store, Logger: testdouble.NewMemoryLogger()})
			resp := app.HandleRequest([]byte(`{"action":"device_id_ensure","payload":{}}`))
			if resp.Success || resp.ErrorCode != "storage_failure" {
				t.Errorf("device_id_ensure on a locked keyring: success=%v code=%q, want storage_failure", resp.Success, resp.ErrorCode)
			}

			if n := store.writes.Load(); n != 0 {
				t.Errorf("a locked keyring received %d write(s)", n)
			}
		})
	}
}

// lockedUnlockerStore is lockedKeyringStore with the Unlocker side, counting
// every unlock request.
type lockedUnlockerStore struct {
	*lockedKeyringStore
	unlocks atomic.Int32
}

func (s *lockedUnlockerStore) EnsureUnlocked(context.Context) error {
	s.unlocks.Add(1)
	return keychain.ErrKeyringLocked
}

// lv175 step 9: background sweeps never ask for an unlock. With the keyring
// locked the startup sweep and a periodic tick return at once, log the skip
// line, and leave the keychain process lock free.
func TestArchiveSessionSweepNeverAsksForAnUnlock(t *testing.T) {
	store := &lockedUnlockerStore{lockedKeyringStore: newLockedKeyringStore(keychain.ErrKeyringLocked)}
	logs := testdouble.NewMemoryLogger()
	app := NewApp(Deps{Store: store, Logger: logs})

	app.SweepExpiredArchiveSession()

	ctx, cancel := context.WithCancel(context.Background())
	ticks := make(chan time.Time)
	stopped := make(chan struct{})
	go func() {
		handlers.RunArchiveSessionSweeper(ctx, app.HandlersDeps(), ticks)
		close(stopped)
	}()
	ticks <- time.Now()
	ticks <- time.Now() // the second send returns only after the first tick's sweep ended
	cancel()
	<-stopped

	if n := store.unlocks.Load(); n != 0 {
		t.Fatalf("a background sweep asked for an unlock %d time(s)", n)
	}
	skipped := 0
	for _, line := range logs.Messages() {
		if strings.Contains(line, "startup sweep skipped, session index unreadable") {
			skipped++
		}
	}
	if skipped < 2 {
		t.Fatalf("skip line logged %d time(s), want one per sweep: %v", skipped, logs.Messages())
	}
	if n := store.writes.Load(); n != 0 {
		t.Fatalf("a sweep on a locked keyring wrote %d time(s)", n)
	}
	free := make(chan error, 1)
	go func() { free <- keychain.WithKeychainProcessLock(store, func() error { return nil }) }()
	select {
	case err := <-free:
		if err != nil {
			t.Fatalf("keychain process lock after the sweeps: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the keychain process lock stayed held after the sweeps")
	}
}
