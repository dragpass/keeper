package chatstate

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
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

// TestAPurgeWhoseMarkerCannotBeWrittenErasesNothing: without the record no
// later Open would know the purge happened, so no erase step may run; the
// failure is a plain one (nothing was erased), not ErrPurgeIncomplete.
func TestAPurgeWhoseMarkerCannotBeWrittenErasesNothing(t *testing.T) {
	store, mem := newTestStore(t)
	if _, err := store.Reserve(testConvA, 1, noWatermark); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	paths := store.paths(testConvA)
	// A directory where the marker file goes makes the marker write fail.
	if err := os.Mkdir(purgePendingPath(store.root, ownerTag(testOwner)), 0o700); err != nil {
		t.Fatal(err)
	}
	secrets := &sealKeyDeleteRefusingStore{MemorySecretStore: mem, refuse: true}

	_, err := Purge(secrets, testOwner)
	if err == nil || errors.Is(err, ErrPurgeIncomplete) {
		t.Fatalf("purge with an unwritable marker = %v, want a failure that erased nothing", err)
	}
	if _, err := os.Stat(paths.record); err != nil {
		t.Fatalf("the record was erased: %v", err)
	}
	if _, err := mem.Get(config.Service, anchorAccount(paths.tag)); err != nil {
		t.Fatalf("the anchor was erased: %v", err)
	}
	if _, err := mem.Get(config.Service, sealKeyAccount(testOwner)); err != nil {
		t.Fatalf("the seal key slot changed: %v", err)
	}
}

// TestPurgeWithNothingToEraseWritesNothing: a purge for an owner with no
// directory, no marker and no seal key creates no state root.
func TestPurgeWithNothingToEraseWritesNothing(t *testing.T) {
	root := filepath.Join(t.TempDir(), "chat-state")
	t.Setenv(RootEnvVar, root)
	removed, err := Purge(testdouble.NewMemorySecretStore(), testOwner)
	if err != nil || removed != 0 {
		t.Fatalf("purge of an untouched owner = %d, %v", removed, err)
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a purge with nothing to erase created the state root: %v", err)
	}
}

// TestPurgeWithNothingToEraseSucceedsInAnUnwritableConfigDir: an owner with
// no state is not a failure because the state root cannot be created.
func TestPurgeWithNothingToEraseSucceedsInAnUnwritableConfigDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory mode bits do not restrict writes on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory mode bits, so the config dir cannot be made unwritable")
	}
	config := t.TempDir()
	t.Setenv(RootEnvVar, filepath.Join(config, "chat-state"))
	if err := os.Chmod(config, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(config, 0o700) })
	if removed, err := Purge(testdouble.NewMemorySecretStore(), testOwner); err != nil || removed != 0 {
		t.Fatalf("purge of an untouched owner under a read-only config dir = %d, %v", removed, err)
	}
}

// TestAFailedDirectoryRemovalKeepsThePurgePending: the marker outlives a
// directory that could not be removed, and the next Open finishes the purge.
func TestAFailedDirectoryRemovalKeepsThePurgePending(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory mode bits do not restrict writes on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory mode bits, so the removal cannot be made to fail")
	}
	store, secrets := newTestStore(t)
	if _, err := store.Reserve(testConvA, 1, noWatermark); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	dir := store.ownerDir()
	leftover, _ := secrets.Get(config.Service, sealKeyAccount(testOwner))
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	if _, err := Purge(secrets, testOwner); !errors.Is(err, ErrPurgeIncomplete) {
		t.Fatalf("purge with an unremovable directory = %v, want ErrPurgeIncomplete", err)
	}
	if _, err := os.Lstat(purgePendingPath(store.root, ownerTag(testOwner))); err != nil {
		t.Fatalf("the marker did not outlive the failed directory removal: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(secrets, testOwner)
	if err != nil {
		t.Fatalf("open after the directory became removable: %v", err)
	}
	defer reopened.Close()
	if current, _ := secrets.Get(config.Service, sealKeyAccount(testOwner)); current == leftover {
		t.Fatal("Open adopted the seal key the purge meant to delete")
	}
	if _, err := os.Stat(store.paths(testConvA).record); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the old record survived the finished purge: %v", err)
	}
}

// TestAMarkerThatCannotBeClearedFailsThePurge: every erase step succeeded,
// but a marker left behind would erase the state the owner builds next, so
// the purge is reported incomplete and the next Open finishes it.
func TestAMarkerThatCannotBeClearedFailsThePurge(t *testing.T) {
	store, secrets := newTestStore(t)
	if _, err := store.Reserve(testConvA, 1, noWatermark); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	removePurgeMarker = func(string) error { return errors.New("test: marker not removable") }
	t.Cleanup(func() { removePurgeMarker = os.Remove })

	if _, err := Purge(secrets, testOwner); !errors.Is(err, ErrPurgeIncomplete) {
		t.Fatalf("purge whose marker stays = %v, want ErrPurgeIncomplete", err)
	}
	if _, err := os.Lstat(purgePendingPath(store.root, ownerTag(testOwner))); err != nil {
		t.Fatalf("marker: %v", err)
	}
	removePurgeMarker = os.Remove
	reopened, err := Open(secrets, testOwner)
	if err != nil {
		t.Fatalf("open after the marker became removable: %v", err)
	}
	reopened.Close()
	if _, err := os.Lstat(purgePendingPath(store.root, ownerTag(testOwner))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the marker survived the finished purge: %v", err)
	}
}

// TestOpenThatSawAFinishedPurgeKeepsTheSuccessorKey: an Open that saw the
// marker, and then waited while that purge finished and a new sign-in minted
// a new seal key, must not purge again on the stale observation.
func TestOpenThatSawAFinishedPurgeKeepsTheSuccessorKey(t *testing.T) {
	secrets, _ := failPurgeLeavingTheSealKey(t)
	secrets.refuse = false
	var successor string
	pendingPurgeObserved = func() {
		pendingPurgeObserved = func() {}
		// Another process finishes the purge, and a new sign-in mints a key.
		if _, err := Purge(secrets, testOwner); err != nil {
			t.Fatalf("purge: %v", err)
		}
		z, err := Open(secrets, testOwner)
		if err != nil {
			t.Fatalf("successor open: %v", err)
		}
		z.Close()
		successor, _ = secrets.Get(config.Service, sealKeyAccount(testOwner))
	}
	t.Cleanup(func() { pendingPurgeObserved = func() {} })

	y, err := Open(secrets, testOwner)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	y.Close()
	if current, err := secrets.Get(config.Service, sealKeyAccount(testOwner)); err != nil || current != successor {
		t.Fatalf("the stale observation purged the successor's seal key: %v", err)
	}
}

// TestPromoteWithAPendingPurgeFinishesItWithoutMintingAKey: dropping
// KeyPackages for an owner whose purge did not finish completes the purge
// and, like for an owner with no seal key, mints none.
func TestPromoteWithAPendingPurgeFinishesItWithoutMintingAKey(t *testing.T) {
	secrets, _ := failPurgeLeavingTheSealKey(t)
	secrets.refuse = false
	if dropped, err := DropKeyPackagesExcept(secrets, testOwner, poolLeafA, poolNow); err != nil || dropped != 0 {
		t.Fatalf("drop with a pending purge = %d, %v", dropped, err)
	}
	if _, err := secrets.Get(config.Service, sealKeyAccount(testOwner)); !errors.Is(err, keychain.ErrSecretNotFound) {
		t.Fatalf("the promote path left a seal key behind: %v", err)
	}
}

// TestPromoteWithAPendingPurgeRefusesWhileTheKeyCannotBeDeleted: the promote
// path fails closed rather than opening the pool under the leftover key.
func TestPromoteWithAPendingPurgeRefusesWhileTheKeyCannotBeDeleted(t *testing.T) {
	secrets, leftover := failPurgeLeavingTheSealKey(t)
	if _, err := DropKeyPackagesExcept(secrets, testOwner, poolLeafA, poolNow); !errors.Is(err, ErrPurgeIncomplete) {
		t.Fatalf("drop with a pending purge and a refused key = %v, want ErrPurgeIncomplete", err)
	}
	if current, _ := secrets.Get(config.Service, sealKeyAccount(testOwner)); current != leftover {
		t.Fatal("the seal key slot changed")
	}
}
