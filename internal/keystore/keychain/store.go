// Package keychain abstracts platform secret storage.
package keychain

import (
	"context"
	"errors"

	"github.com/zalando/go-keyring"
)

// ErrSecretNotFound lets SecretStore implementations return a consistent
// sentinel. The keyring package exposes `keyring.ErrNotFound`, but importing
// that directly from external code increases coupling, so this alias lives
// inside the keystore package.
var ErrSecretNotFound = errors.New("secret not found")

// ErrKeyringLocked means the keyring call did not run because the keyring is
// locked: an unlock was declined, dismissed or not answered in time, or the
// collection was (again) locked when a call made under a Keeper lock reached
// it (lv175). It never wraps or equals ErrSecretNotFound: callers that create
// an item when it is absent must not read a locked keyring as absence.
var ErrKeyringLocked = errors.New("keyring locked")

// ErrKeyringOutcomeUnknown means a write or delete was abandoned at its call
// deadline: the keyring daemon may still have applied it. Like
// ErrKeyringLocked it is a failure, never absence.
var ErrKeyringOutcomeUnknown = errors.New("keyring write outcome unknown")

// ItemValueLimit is the largest value, in bytes, that the vendored go-keyring
// v0.2.6 stores on every release platform. Windows refuses a value over 2560
// bytes (keyring_windows.go). macOS stores the prefix "go-keyring-base64:"
// plus the Base64 value and refuses more than 4096 bytes (keyring_darwin.go),
// so a raw value over 3057 bytes fails there. The Linux Secret Service backend
// sets no limit in the library. A larger value fails with
// keyring.ErrSetDataTooBig before any OS call, so a record that may exceed it
// must be split across items.
const ItemValueLimit = 2560

// SecretStore is the minimum contract for an OS Keychain-style secret store.
// Get / Set / Delete cover every storage flow in the keystore package.
//
//   - Get: returns ErrSecretNotFound (or a wrapping error) when missing.
//   - Set: calling twice on the same (service, account) overwrites.
//   - Delete: deleting a missing entry may return an error (same as keyring).
type SecretStore interface {
	Get(service, account string) (string, error)
	Set(service, account, value string) error
	Delete(service, account string) error
}

// Unlocker is the optional side of a SecretStore whose keyring can be locked
// and unlocked through a prompt (the Linux Secret Service, lv175). A request
// entry calls EnsureUnlocked before it takes any Keeper lock; the store's
// Get, Set and Delete never prompt. It returns nil once the keyring is
// unlocked and ErrKeyringLocked when ctx ends first or the unlock was
// declined; leaving early never makes the store act later. A ctx that has
// already ended raises no prompt and joins none: it only reports whether the
// keyring is unlocked now (lv197 relies on this for frames the user did not
// cause). Stores without it (macOS, Windows, memory, E2E mock) need no
// unlock step.
type Unlocker interface {
	EnsureUnlocked(ctx context.Context) error
}

// KeyringSecretStore uses the platform keyring and the configured e2e mirror.
type KeyringSecretStore struct{}

func (KeyringSecretStore) usesPlatformKeyring() {}

func (KeyringSecretStore) Get(service, account string) (string, error) {
	v, err := krGet(service, account)
	if err != nil {
		if errors.Is(err, keyring.ErrNotFound) {
			return "", ErrSecretNotFound
		}
		return "", err
	}
	return v, nil
}

func (KeyringSecretStore) Set(service, account, value string) error {
	return krSet(service, account, value)
}

func (KeyringSecretStore) Delete(service, account string) error {
	err := krDelete(service, account)
	if errors.Is(err, keyring.ErrNotFound) {
		return ErrSecretNotFound
	}
	return err
}
