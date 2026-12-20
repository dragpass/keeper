package keystore

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// epochFaultStore fails reads or writes of the chat runtime epoch item on
// demand and leaves every other item alone: a keyring that cannot be read
// or written at that moment, as opposed to one that holds no epoch.
type epochFaultStore struct {
	keychain.SecretStore
	failRead  atomic.Pointer[error]
	failWrite atomic.Pointer[error]
	writes    atomic.Int32 // epoch writes that reached the store
}

func newEpochFaultStore() *epochFaultStore {
	return &epochFaultStore{SecretStore: testdouble.NewMemorySecretStore()}
}

func (s *epochFaultStore) Get(service, account string) (string, error) {
	if account == chatRuntimeEpochAccount {
		if err := s.failRead.Load(); err != nil {
			return "", *err
		}
	}
	return s.SecretStore.Get(service, account)
}

func (s *epochFaultStore) Set(service, account, value string) error {
	if account == chatRuntimeEpochAccount {
		if err := s.failWrite.Load(); err != nil {
			return *err
		}
		s.writes.Add(1)
	}
	return s.SecretStore.Set(service, account, value)
}

func (s *epochFaultStore) storedEpoch(t *testing.T) string {
	t.Helper()
	raw, err := s.SecretStore.Get(config.Service, chatRuntimeEpochAccount)
	if err != nil {
		t.Fatalf("stored epoch: %v", err)
	}
	return raw
}

func epochFaultApp(t *testing.T) (*App, *leaseClock, *epochFaultStore) {
	t.Helper()
	clock := &leaseClock{now: time.Unix(1_800_000_000, 0)}
	store := newEpochFaultStore()
	return NewApp(Deps{Store: store, Clock: clock.Now, Logger: testdouble.NewMemoryLogger()}), clock, store
}

var epochReadFailures = map[string]error{
	"keyring locked":         keychain.ErrKeyringLocked,
	"write outcome unknown":  keychain.ErrKeyringOutcomeUnknown,
	"another keychain error": errors.New("keychain access was refused"),
	"wrapped keyring locked": errors.Join(errors.New("get item"), keychain.ErrKeyringLocked),
}

// lv200 F1: a keyring that could not be read does not hold "no epoch". A
// restarted Keeper that cannot read the stored epoch answers a storage
// failure for a claim and for a gated call, never chat_runtime_revoked (which
// makes the App clear its chat records), mints nothing and leaves the stored
// epoch as it is. Once the read works, the runtime that held the epoch goes
// on with it.
func TestEpochReadFailureIsNotAnAbsentEpoch(t *testing.T) {
	for name, readErr := range epochReadFailures {
		t.Run(name, func(t *testing.T) {
			app, clock, store := epochFaultApp(t)
			epoch := claimed(t, app, clock, holderA, sessionA, "")
			stored := store.storedEpoch(t)
			writes := store.writes.Load()

			restarted := NewApp(Deps{Store: store, Clock: clock.Now, Logger: testdouble.NewMemoryLogger()})
			store.failRead.Store(&readErr)

			claim := restarted.ClaimChatRuntime(holderA, sessionA, farSession(clock), epoch)
			if claim.Granted || claim.Revoked != "" || !claim.Unavailable {
				t.Fatalf("claim while the epoch cannot be read: %+v, want unavailable and not revoked", claim)
			}
			resp := restarted.HandleAppChatWrite(context.Background(), sessionA, epoch, []byte(`{"action":"ping","request_id":"w"}`))
			if resp.Success || resp.ErrorCode != "storage_failure" || resp.RequestID != "w" {
				t.Fatalf("gated call while the epoch cannot be read: %+v, want storage_failure", resp)
			}
			if got := store.storedEpoch(t); got != stored || store.writes.Load() != writes {
				t.Fatalf("the stored epoch changed (%q -> %q, %d write(s)) on a failed read", stored, got, store.writes.Load()-writes)
			}

			store.failRead.Store(nil)
			if after := claimed(t, restarted, clock, holderA, sessionA, epoch); after != epoch {
				t.Fatalf("the epoch moved once the read worked: %q -> %q", epoch, after)
			}
		})
	}
}

// An absent epoch item is still created on first use, and a stored record
// that does not parse is replaced: neither is a failed read.
func TestEpochIsStillCreatedWhenAbsentOrDamaged(t *testing.T) {
	app, clock, store := epochFaultApp(t)
	first := claimed(t, app, clock, holderA, sessionA, "")
	if store.writes.Load() != 1 {
		t.Fatalf("an absent epoch wrote %d time(s), want one", store.writes.Load())
	}

	if err := store.SecretStore.Set(config.Service, chatRuntimeEpochAccount, "{not json"); err != nil {
		t.Fatal(err)
	}
	restarted := NewApp(Deps{Store: store, Clock: clock.Now, Logger: testdouble.NewMemoryLogger()})
	claim := restarted.ClaimChatRuntime(holderA, sessionA, farSession(clock), first)
	if claim.Granted || claim.Revoked == "" {
		t.Fatalf("claim with the epoch of a record that was damaged: %+v, want revoked", claim)
	}
	if fresh := claimed(t, restarted, clock, holderA, sessionA, ""); fresh == first {
		t.Fatal("a damaged record kept the old epoch")
	}
}

// lv200 F2: a revocation whose new epoch cannot be written is refused before
// its action runs. Nothing is erased, the epoch does not move, and the
// runtime that holds it goes on; a restart cannot bring back an epoch that
// was never left. With the write working again the same action revokes.
func TestRevocationThatCannotBeRecordedIsRefusedBeforeItRuns(t *testing.T) {
	writeErr := error(keychain.ErrKeyringLocked)
	for _, tc := range []struct {
		name, reason string
		frame        func(t *testing.T, store keychain.SecretStore) string
	}{
		{"reset", ChatRuntimeRevokedReset, func(*testing.T, keychain.SecretStore) string { return resetFrame }},
		{"purge", ChatRuntimeRevokedPurged, func(t *testing.T, store keychain.SecretStore) string {
			return string(purgeFrameWith(t, bindPurgeOwner(t, store)))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, clock, store := epochFaultApp(t)
			frame := tc.frame(t, store)
			epoch := claimed(t, app, clock, holderA, sessionA, "")
			stored := store.storedEpoch(t)
			if err := store.SecretStore.Set(config.Service, config.DeviceID, "11111111-1111-4111-8111-111111111111"); err != nil {
				t.Fatal(err)
			}

			store.failWrite.Store(&writeErr)
			resp := app.HandleRequest([]byte(frame))
			if resp.Success || resp.ErrorCode != "storage_failure" {
				t.Fatalf("%s while the epoch cannot be written: %+v, want storage_failure", tc.name, resp)
			}
			if got, err := store.SecretStore.Get(config.Service, config.DeviceID); err != nil || got == "" {
				t.Fatalf("the refused %s ran: device id %q, %v", tc.name, got, err)
			}
			if got := store.storedEpoch(t); got != stored {
				t.Fatalf("the stored epoch changed on a refused %s", tc.name)
			}
			if renewed := claimed(t, app, clock, holderA, sessionA, epoch); renewed != epoch {
				t.Fatalf("the epoch moved in memory on a refused %s: %q -> %q", tc.name, epoch, renewed)
			}
			restarted := NewApp(Deps{Store: store, Clock: clock.Now, Logger: testdouble.NewMemoryLogger()})
			if after := claimed(t, restarted, clock, holderA, sessionA, epoch); after != epoch {
				t.Fatalf("a restart after the refused %s changed the epoch", tc.name)
			}

			store.failWrite.Store(nil)
			if resp := restarted.HandleRequest([]byte(frame)); !resp.Success {
				t.Fatalf("%s with the write working: %+v", tc.name, resp)
			}
			if claim := restarted.ClaimChatRuntime(holderA, sessionA, farSession(clock), epoch); claim.Granted || claim.Revoked != tc.reason {
				t.Fatalf("re-claim after the %s: %+v, want revoked %s", tc.name, claim, tc.reason)
			}
		})
	}
}

// A revocation that follows a change already made (a purge that erased, a
// chat login that committed) cannot be refused any more. When its write
// fails the new epoch is kept in memory and written at the next use of the
// epoch, so the old one comes back only if Keeper restarts before any.
func TestRevocationAfterTheFactIsWrittenAtTheNextUse(t *testing.T) {
	writeErr := error(keychain.ErrKeyringLocked)
	app, clock, store := epochFaultApp(t)
	epoch := claimed(t, app, clock, holderA, sessionA, "")
	stored := store.storedEpoch(t)

	store.failWrite.Store(&writeErr)
	app.chatRuntime.mu.Lock()
	app.revokeLocked(ChatRuntimeRevokedPurged)
	app.chatRuntime.mu.Unlock()
	if claim := app.ClaimChatRuntime(holderA, sessionA, farSession(clock), epoch); claim.Granted || claim.Revoked != ChatRuntimeRevokedPurged {
		t.Fatalf("the old epoch after a revocation whose write failed: %+v, want revoked", claim)
	}
	if got := store.storedEpoch(t); got != stored {
		t.Fatal("the failing store took the write")
	}

	store.failWrite.Store(nil)
	fresh := claimed(t, app, clock, holderA, sessionA, "")
	if got := store.storedEpoch(t); got == stored {
		t.Fatal("the new epoch was not written at the next use")
	}
	restarted := NewApp(Deps{Store: store, Clock: clock.Now, Logger: testdouble.NewMemoryLogger()})
	if claim := restarted.ClaimChatRuntime(holderA, sessionA, farSession(clock), epoch); claim.Granted || claim.Revoked == "" {
		t.Fatalf("the old epoch after a restart: %+v, want revoked", claim)
	}
	if after := claimed(t, restarted, clock, holderA, sessionA, fresh); after != fresh {
		t.Fatalf("the new epoch did not survive the restart: %q -> %q", fresh, after)
	}
}
