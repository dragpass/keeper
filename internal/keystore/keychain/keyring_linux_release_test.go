//go:build linux && !keeper_e2e

package keychain

import (
	"context"
	"errors"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/keychain/secretservice"
)

// failingBackend answers every call with err.
type failingBackend struct{ err error }

func (b failingBackend) Get(string, string) (string, error)   { return "", b.err }
func (b failingBackend) Set(string, string, string) error     { return b.err }
func (b failingBackend) Delete(string, string) error          { return b.err }
func (b failingBackend) EnsureUnlocked(context.Context) error { return b.err }

// The Linux store hands the client's outcomes on unchanged in meaning: a
// locked keyring or an unknown write outcome is never "not found".
func TestLinuxKeyringStoreMapsSecretServiceErrors(t *testing.T) {
	t.Cleanup(func() { testKeyringBackend = nil })
	store := KeyringSecretStore{}
	var _ Unlocker = store

	cases := []struct {
		err      error
		get, set error
	}{
		{secretservice.ErrNotFound, ErrSecretNotFound, nil},
		{secretservice.ErrLocked, ErrKeyringLocked, ErrKeyringLocked},
		{secretservice.ErrOutcomeUnknown, ErrKeyringOutcomeUnknown, ErrKeyringOutcomeUnknown},
	}
	for _, c := range cases {
		testKeyringBackend = failingBackend{err: c.err}
		if _, err := store.Get("s", "a"); !errors.Is(err, c.get) {
			t.Errorf("Get with %v: %v, want %v", c.err, err, c.get)
		}
		if c.set != nil {
			if err := store.Set("s", "a", "v"); !errors.Is(err, c.set) || errors.Is(err, ErrSecretNotFound) {
				t.Errorf("Set with %v: %v, want %v", c.err, err, c.set)
			}
			if err := store.EnsureUnlocked(context.Background()); !errors.Is(err, c.set) {
				t.Errorf("EnsureUnlocked with %v: %v, want %v", c.err, err, c.set)
			}
		}
	}
	testKeyringBackend = failingBackend{err: secretservice.ErrNotFound}
	if err := store.Delete("s", "a"); !errors.Is(err, ErrSecretNotFound) {
		t.Errorf("Delete of a missing item: %v", err)
	}
}

// The store uses go-keyring (mockable in tests) until main calls
// UseSecretService; afterwards it uses Keeper's own client.
func TestSecretServiceOnlyAfterUseSecretService(t *testing.T) {
	if _, ok := platformKeyring().(goKeyring); !ok {
		t.Fatalf("platform keyring before UseSecretService: %T", platformKeyring())
	}
	t.Cleanup(func() {
		secretServiceMu.Lock()
		secretServiceKeyring = nil
		secretServiceMu.Unlock()
	})
	UseSecretService()
	if _, ok := platformKeyring().(*secretservice.Client); !ok {
		t.Fatalf("platform keyring after UseSecretService: %T", platformKeyring())
	}
}
