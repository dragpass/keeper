//go:build linux && !keeper_e2e

package keychain

import (
	"context"
	"errors"
	"sync"

	"github.com/zalando/go-keyring"

	"github.com/dragpass/keeper/internal/keystore/keychain/secretservice"
)

// On Linux a release build talks to the Secret Service through Keeper's own
// client (lv175), which never prompts inside a keyring call and waits for an
// unlock prompt only in EnsureUnlocked, at a request entry before any Keeper
// lock. Items are the ones go-keyring v0.2.6 reads and writes.

// keyringBackend is the platform keyring as the store uses it.
type keyringBackend interface {
	Get(service, account string) (string, error)
	Set(service, account, value string) error
	Delete(service, account string) error
	EnsureUnlocked(ctx context.Context) error
}

// secretServiceKeyring is set by UseSecretService; until then the store uses
// go-keyring. A release binary sets it in main before anything reads the
// keyring. A test binary never does, so the existing tests keep replacing
// go-keyring with its mock (keyring.MockInit) and no test reaches a real
// Secret Service.
var (
	secretServiceMu      sync.Mutex
	secretServiceKeyring keyringBackend
)

// testKeyringBackend, when set by a test, replaces the platform keyring.
var testKeyringBackend keyringBackend

// UseSecretService makes the store use Keeper's own Secret Service client
// (lv175). main calls it once, before the first keyring call.
func UseSecretService() {
	secretServiceMu.Lock()
	defer secretServiceMu.Unlock()
	if secretServiceKeyring == nil {
		secretServiceKeyring = secretservice.New(secretservice.DBus{}, secretservice.CallTimeout)
	}
}

func platformKeyring() keyringBackend {
	if testKeyringBackend != nil {
		return testKeyringBackend
	}
	secretServiceMu.Lock()
	defer secretServiceMu.Unlock()
	if secretServiceKeyring != nil {
		return secretServiceKeyring
	}
	return goKeyring{}
}

// goKeyring is go-keyring as a keyringBackend: test binaries, and any
// process that did not call UseSecretService.
type goKeyring struct{}

func (goKeyring) Get(service, account string) (string, error) { return keyring.Get(service, account) }

func (goKeyring) Set(service, account, value string) error {
	return keyring.Set(service, account, value)
}

func (goKeyring) Delete(service, account string) error { return keyring.Delete(service, account) }

func (goKeyring) EnsureUnlocked(context.Context) error { return nil }

// keyringError maps the client's errors to the store's: absence stays
// keyring.ErrNotFound (store.go turns it into ErrSecretNotFound), and the
// two failures become ErrKeyringLocked and ErrKeyringOutcomeUnknown, which
// never match ErrSecretNotFound.
func keyringError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, secretservice.ErrNotFound):
		return keyring.ErrNotFound
	case errors.Is(err, secretservice.ErrOutcomeUnknown):
		return ErrKeyringOutcomeUnknown
	case errors.Is(err, secretservice.ErrLocked):
		return ErrKeyringLocked
	default:
		return err
	}
}

func krSet(service, user, value string) error {
	return keyringError(platformKeyring().Set(service, user, value))
}

func krGet(service, user string) (string, error) {
	value, err := platformKeyring().Get(service, user)
	return value, keyringError(err)
}

func krDelete(service, user string) error {
	return keyringError(platformKeyring().Delete(service, user))
}

// EnsureUnlocked makes KeyringSecretStore an Unlocker on Linux.
func (KeyringSecretStore) EnsureUnlocked(ctx context.Context) error {
	return keyringError(platformKeyring().EnsureUnlocked(ctx))
}
