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
			// The reset clears the device id when it runs; the purge's own
			// refusal above is its evidence.
			if got, err := store.SecretStore.Get(config.Service, config.DeviceID); tc.name == "reset" && (err != nil || got == "") {
				t.Fatalf("the refused reset ran: device id %q, %v", got, err)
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

func restartedOver(store keychain.SecretStore, clock *leaseClock) *App {
	return NewApp(Deps{Store: store, Clock: clock.Now, Logger: testdouble.NewMemoryLogger()})
}

// A refused revocation leaves the epoch as it found it, including the fact
// that it still has to be written. An epoch minted while the keyring could
// not be written, then a refused reset: once the keyring works the epoch is
// written at its next use, so a restart does not mint another one and answer
// the runtime that holds it "revoked".
func TestRefusedRevocationKeepsAnUnwrittenEpochToBeWritten(t *testing.T) {
	writeErr := error(keychain.ErrKeyringLocked)
	app, clock, store := epochFaultApp(t)
	store.failWrite.Store(&writeErr)
	epoch := claimed(t, app, clock, holderA, sessionA, "")
	if resp := app.HandleRequest([]byte(resetFrame)); resp.ErrorCode != "storage_failure" {
		t.Fatalf("reset while the epoch cannot be written: %+v", resp)
	}

	store.failWrite.Store(nil)
	if renewed := claimed(t, app, clock, holderA, sessionA, epoch); renewed != epoch {
		t.Fatalf("the epoch moved: %q -> %q", epoch, renewed)
	}
	if _, err := store.SecretStore.Get(config.Service, chatRuntimeEpochAccount); err != nil {
		t.Fatalf("the epoch was not written at its next use: %v", err)
	}
	if after := claimed(t, restartedOver(store, clock), clock, holderA, sessionA, epoch); after != epoch {
		t.Fatalf("a restart changed the epoch: %q -> %q", epoch, after)
	}
}

// The admission check of a purge writes back what the store holds, never
// this process's older copy. Another Keeper process on the same keyring (a
// standalone Native Messaging host) recorded a revocation; a purge admitted
// here that erases nothing must not undo it, and this process's own lease
// under the old epoch ends.
func TestPurgeAdmissionDoesNotUndoARevocationRecordedElsewhere(t *testing.T) {
	owner, clock, store := epochFaultApp(t)
	stale := bindPurgeOwner(t, store)
	bindPurgeOwner(t, store)
	epoch := claimed(t, owner, clock, holderA, sessionA, "")

	other := restartedOver(store, clock)
	if resp := other.HandleRequest([]byte(resetFrame)); !resp.Success {
		t.Fatalf("reset in the other process: %+v", resp)
	}
	moved := store.storedEpoch(t)

	if resp := owner.HandleRequest(purgeFrameWith(t, stale)); !resp.Success {
		t.Fatalf("purge naming an earlier sign-in: %+v", resp)
	}
	if got := store.storedEpoch(t); got != moved {
		t.Fatalf("the purge admission wrote %s over the recorded revocation %s", got, moved)
	}
	if claim := restartedOver(store, clock).ClaimChatRuntime(holderA, sessionA, farSession(clock), epoch); claim.Granted || claim.Revoked != ChatRuntimeRevokedReset {
		t.Fatalf("the pre-reset epoch after a restart: %+v, want revoked reset", claim)
	}
	if claim := owner.ClaimChatRuntime(holderA, sessionA, farSession(clock), epoch); claim.Granted || claim.Revoked != ChatRuntimeRevokedReset {
		t.Fatalf("the pre-reset epoch in the process that admitted the purge: %+v, want revoked reset", claim)
	}
}

// An App caller's revoking action is refused the same way, and the refusal
// drops nothing: the lease it holds still admits a gated call.
func TestAppRevokingActionIsRefusedWhenTheEpochCannotBeWritten(t *testing.T) {
	writeErr := error(keychain.ErrKeyringLocked)
	app, clock, store := epochFaultApp(t)
	generation := bindPurgeOwner(t, store)
	epoch := claimed(t, app, clock, holderA, sessionA, "")

	store.failWrite.Store(&writeErr)
	resp := app.HandleAppRequest(context.Background(), sessionA, epoch, purgeFrameWith(t, generation))
	if resp.Success || resp.ErrorCode != "storage_failure" {
		t.Fatalf("App purge while the epoch cannot be written: %+v, want storage_failure", resp)
	}
	store.failWrite.Store(nil)
	if resp := app.HandleAppRequest(context.Background(), sessionA, epoch, []byte(gatedFrame)); !gatedActionRan(resp) {
		t.Fatalf("the holder's gated call after the refused purge: %+v, want it admitted", resp)
	}
	if claim := app.ClaimChatRuntime(holderB, sessionB, farSession(clock), ""); claim.Granted || claim.BusyHolder != ChatRuntimeHolderApp {
		t.Fatalf("another holder's claim after the refused purge: %+v, want busy (the lease was kept)", claim)
	}
}

// The bound claim the App route uses answers a storage failure for an
// unreadable epoch and writes nothing.
func TestBoundClaimAnswersStorageFailureForAnUnreadableEpoch(t *testing.T) {
	readErr := error(keychain.ErrKeyringLocked)
	app, clock, store := epochFaultApp(t)
	store.failRead.Store(&readErr)
	claim, failure := app.ClaimChatRuntimeBound(context.Background(), holderA, sessionA, farSession(clock), "", "", 0)
	if claim.Granted || failure != "storage_failure" || store.writes.Load() != 0 {
		t.Fatalf("bound claim: %+v failure=%q writes=%d, want storage_failure and no write", claim, failure, store.writes.Load())
	}
}

// A stored value that is empty or carries no id is a damaged record, not a
// failed read: it is replaced, which revokes the epoch it stood for.
func TestEmptyStoredEpochIsADamagedRecord(t *testing.T) {
	for name, value := range map[string]string{"empty": "", "no id": "{}"} {
		t.Run(name, func(t *testing.T) {
			app, clock, store := epochFaultApp(t)
			first := claimed(t, app, clock, holderA, sessionA, "")
			if err := store.SecretStore.Set(config.Service, chatRuntimeEpochAccount, value); err != nil {
				t.Fatal(err)
			}
			restarted := restartedOver(store, clock)
			if claim := restarted.ClaimChatRuntime(holderA, sessionA, farSession(clock), first); claim.Granted || claim.Revoked == "" || claim.Unavailable {
				t.Fatalf("claim over a record holding %q: %+v, want revoked", value, claim)
			}
			if fresh := claimed(t, restarted, clock, holderA, sessionA, ""); fresh == first {
				t.Fatal("the damaged record kept the old epoch")
			}
		})
	}
}

// A committed chat sign-in revokes the runtime of before even when the
// stored epoch cannot be read then: the change is already made, so a fresh
// epoch replaces the stored one and every earlier epoch is revoked.
func TestCommittedChatLoginRevokesOverAnUnreadableEpoch(t *testing.T) {
	readErr := error(keychain.ErrKeyringLocked)
	app, clock, store := epochFaultApp(t)
	if err := keychain.SavePublicKey(store, "pk"); err != nil {
		t.Fatal(err)
	}
	epoch := claimed(t, app, clock, holderA, sessionA, "")
	restarted := restartedOver(store, clock)
	if resp := restarted.PrepareChatLogin(context.Background(), "intent-1", "", 0); !resp.Success {
		t.Fatalf("prepare: %+v", resp)
	}
	store.failRead.Store(&readErr)
	if resp := restarted.CommitChatLogin(context.Background(), "intent-1", purgeOwner, "alice"); !resp.Success {
		t.Fatalf("commit: %+v", resp)
	}
	store.failRead.Store(nil)
	if claim := restarted.ClaimChatRuntime(holderA, sessionA, farSession(clock), epoch); claim.Granted || claim.Revoked == "" {
		t.Fatalf("the epoch of before the sign-in: %+v, want revoked", claim)
	}
	if claim := restartedOver(store, clock).ClaimChatRuntime(holderA, sessionA, farSession(clock), epoch); claim.Granted || claim.Revoked == "" {
		t.Fatalf("the epoch of before the sign-in after a restart: %+v, want revoked", claim)
	}
}
