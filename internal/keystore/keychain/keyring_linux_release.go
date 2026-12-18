//go:build linux && !keeper_e2e

package keychain

import (
	"context"
	"errors"
	"testing"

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

var secretServiceKeyring keyringBackend = secretservice.New(secretservice.DBus{}, secretservice.CallTimeout)

// testKeyringBackend, when set by a test, replaces the platform keyring.
var testKeyringBackend keyringBackend

// platformKeyring is the Secret Service client in a release binary. A test
// binary keeps go-keyring, which the existing tests replace with its mock
// (keyring.MockInit), exactly as before lv175: without it a test run on a
// Linux desktop would reach the developer's real keyring.
func platformKeyring() keyringBackend {
	if testKeyringBackend != nil {
		return testKeyringBackend
	}
	if testing.Testing() {
		return goKeyring{}
	}
	return secretServiceKeyring
}

// goKeyring is go-keyring as a keyringBackend, for test binaries only.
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
