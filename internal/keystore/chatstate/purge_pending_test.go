package chatstate

import (
	"errors"
	"os"
	"testing"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

var errSealKeyDeleteRefused = errors.New("test: seal key item could not be deleted")

// sealKeyDeleteRefusingStore stands in for a locked Linux Secret Service
// collection as lv102 observed it: the owner directory goes, the seal-key item
// refuses deletion.
type sealKeyDeleteRefusingStore struct {
	*testdouble.MemorySecretStore
	refuse bool
}

func (s *sealKeyDeleteRefusingStore) Delete(service, account string) error {
	if s.refuse && account == sealKeyAccount(testOwner) {
		return errSealKeyDeleteRefused
	}
	return s.MemorySecretStore.Delete(service, account)
}

// failPurgeLeavingTheSealKey runs a purge that removes the owner directory and
// fails to delete the seal key, and returns the store (still refusing) and the
// leftover seal key value.
func failPurgeLeavingTheSealKey(t *testing.T) (*sealKeyDeleteRefusingStore, string) {
	t.Helper()
	store, mem := newTestStore(t)
	if _, err := store.Reserve(testConvA, 1, noWatermark); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	dir := store.ownerDir()
	leftover, err := mem.Get(config.Service, sealKeyAccount(testOwner))
	if err != nil {
		t.Fatalf("seal key before the purge: %v", err)
	}
	secrets := &sealKeyDeleteRefusingStore{MemorySecretStore: mem, refuse: true}
	if _, err := Purge(secrets, testOwner); !errors.Is(err, ErrPurgeIncomplete) {
		t.Fatalf("purge = %v, want ErrPurgeIncomplete", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owner directory survived the purge: %v", err)
	}
	if got, err := mem.Get(config.Service, sealKeyAccount(testOwner)); err != nil || got != leftover {
		t.Fatalf("the failed purge should have left the seal key: %v", err)
	}
	return secrets, leftover
}

// TestOpenAfterAFailedPurgeDoesNotAdoptTheLeftoverSealKey: once the item can
// be deleted again, the next Open finishes the purge and mints a new key
// instead of opening the state under the key the purge meant to delete.
func TestOpenAfterAFailedPurgeDoesNotAdoptTheLeftoverSealKey(t *testing.T) {
	secrets, leftover := failPurgeLeavingTheSealKey(t)
	secrets.refuse = false

	reopened, err := Open(secrets, testOwner)
	if err != nil {
		t.Fatalf("open after the failed purge: %v", err)
	}
	defer reopened.Close()
	current, err := secrets.Get(config.Service, sealKeyAccount(testOwner))
	if err != nil {
		t.Fatalf("no seal key after the reopen: %v", err)
	}
	if current == leftover {
		t.Fatal("Open adopted the seal key a failed purge meant to delete")
	}

	// The finished purge is not repeated: the next Open keeps the new key.
	again, err := Open(secrets, testOwner)
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	defer again.Close()
	if after, err := secrets.Get(config.Service, sealKeyAccount(testOwner)); err != nil || after != current {
		t.Fatalf("a second Open replaced the new seal key: %v", err)
	}
}

// TestOpenAfterAFailedPurgeRefusesWhileTheKeyCannotBeDeleted: while the
// leftover key still cannot be deleted, Open fails instead of using it.
func TestOpenAfterAFailedPurgeRefusesWhileTheKeyCannotBeDeleted(t *testing.T) {
	secrets, leftover := failPurgeLeavingTheSealKey(t)

	if s, err := Open(secrets, testOwner); !errors.Is(err, ErrPurgeIncomplete) {
		if s != nil {
			s.Close()
		}
		t.Fatalf("open while the seal key cannot be deleted = %v, want ErrPurgeIncomplete", err)
	}
	if got, err := secrets.Get(config.Service, sealKeyAccount(testOwner)); err != nil || got != leftover {
		t.Fatalf("the refused Open changed the seal key slot: %v", err)
	}
}

// TestPurgeAllRemovesASealKeyWhoseDirectoryIsGone: a device reset reaches the
// seal key a failed purge left behind even though its directory is gone.
func TestPurgeAllRemovesASealKeyWhoseDirectoryIsGone(t *testing.T) {
	secrets, _ := failPurgeLeavingTheSealKey(t)
	secrets.refuse = false

	if _, err := PurgeAll(secrets); err != nil {
		t.Fatalf("purge all: %v", err)
	}
	if _, err := secrets.Get(config.Service, sealKeyAccount(testOwner)); !errors.Is(err, keychain.ErrSecretNotFound) {
		t.Fatalf("the seal key without a directory survived the device reset: %v", err)
	}
	// Nothing is left for a later Open to finish: it mints a fresh key and
	// a second Open keeps it.
	first, err := Open(secrets, testOwner)
	if err != nil {
		t.Fatalf("open after reset: %v", err)
	}
	first.Close()
	minted, err := secrets.Get(config.Service, sealKeyAccount(testOwner))
	if err != nil {
		t.Fatalf("no seal key after open: %v", err)
	}
	second, err := Open(secrets, testOwner)
	if err != nil {
		t.Fatalf("second open after reset: %v", err)
	}
	second.Close()
	if after, err := secrets.Get(config.Service, sealKeyAccount(testOwner)); err != nil || after != minted {
		t.Fatalf("the reset left a pending purge behind: %v", err)
	}
}

// TestPurgeAllReportsASealKeyWhoseDirectoryIsGoneAndStillCannotBeDeleted:
// the reset does not report success while that key remains.
func TestPurgeAllReportsASealKeyWhoseDirectoryIsGoneAndStillCannotBeDeleted(t *testing.T) {
	secrets, _ := failPurgeLeavingTheSealKey(t)

	if _, err := PurgeAll(secrets); !errors.Is(err, ErrPurgeIncomplete) {
		t.Fatalf("purge all with the seal key still refused = %v, want ErrPurgeIncomplete", err)
	}
}

// TestPurgeAllIgnoresAMarkerNameNoOwnerTagProduces: a marker name is joined to
// the root and purged, so one that is not an owner tag must not be followed;
// a bare suffix would name the root itself.
func TestPurgeAllIgnoresAMarkerNameNoOwnerTagProduces(t *testing.T) {
	store, secrets := newTestStore(t)
	if _, err := store.Reserve(testConvA, 1, noWatermark); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	root := store.root
	for _, name := range []string{purgePendingSuffix, "..." + purgePendingSuffix, "seal" + purgePendingSuffix} {
		if err := os.WriteFile(root+string(os.PathSeparator)+name, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := pendingPurgeTag(name); ok {
			t.Fatalf("%q was taken for an owner tag", name)
		}
	}
	if _, err := PurgeAll(secrets); err != nil {
		t.Fatalf("purge all: %v", err)
	}
	if _, err := os.Stat(root); err != nil {
		t.Fatalf("the state root went with a stray marker: %v", err)
	}
}
