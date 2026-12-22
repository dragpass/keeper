package keychain

import (
	"errors"
	"fmt"
	"time"
)

const (
	personalKeyBundleLockTimeout = 5 * time.Second
	personalKeyBundleLockRetry   = 25 * time.Millisecond
)

var errPersonalKeyBundleLockTimeout = errors.New("personal key bundle lock timeout")

// ErrProcessLockTimeout is what the keychain process lock answers when
// neither half could be taken in time: another request of this process, or
// another Keeper process, held it. Exported so a handler's log can tell it
// from a failure of the keyring itself (lv211).
var ErrProcessLockTimeout = errPersonalKeyBundleLockTimeout

// personalKeyBundleMu is the in-process half: a one-slot channel, so a
// caller in this process waits for it no longer than another process waits
// for the file lock (lv175 W5). A holder stuck in a slow keyring call then
// costs the next caller a storage failure, not a wait without limit.
var personalKeyBundleMu = make(chan struct{}, 1)

// personalKeyBundleInProcessTimeout is personalKeyBundleLockTimeout; tests
// shorten it.
var personalKeyBundleInProcessTimeout = personalKeyBundleLockTimeout

// acquirePersonalKeyBundleInProcess takes the in-process half or fails with
// errPersonalKeyBundleLockTimeout. The returned release runs once per
// successful acquire.
func acquirePersonalKeyBundleInProcess() (func(), error) {
	timeout := personalKeyBundleInProcessTimeout
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case personalKeyBundleMu <- struct{}{}:
		return func() { <-personalKeyBundleMu }, nil
	case <-timer.C:
		return nil, fmt.Errorf("%w after %s (in process)", errPersonalKeyBundleLockTimeout, timeout)
	}
}

// withPersonalKeyBundleLock is the keychain process lock: an in-process mutex
// in front of a cross-process file lock. Neither half is reentrant, so fn
// must use only the ...Locked helpers. A read-check-write that must not be
// split by another process is one keychain function taking a callback
// (AdoptPersonalDeviceWrappedDEK, SealPersonalDeviceWrappedDEK, EnsureDeviceKey),
// not a lock scope opened by a handler: a handler would hold it across RSA
// key generation or PBKDF2, and another process waits for it at most
// personalKeyBundleLockTimeout.
func withPersonalKeyBundleLock(store SecretStore, fn func() error) error {
	release, err := acquirePersonalKeyBundleInProcess()
	if err != nil {
		return err
	}
	defer release()

	if !usesPlatformKeyring(store) {
		return fn()
	}
	unlock, err := acquirePersonalKeyBundleProcessLock()
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}

func WithKeychainProcessLock(store SecretStore, fn func() error) error {
	return withPersonalKeyBundleLock(store, fn)
}

func usesPlatformKeyring(store SecretStore) bool {
	_, ok := store.(platformKeyringBackedStore)
	return ok
}

type platformKeyringBackedStore interface {
	usesPlatformKeyring()
}

func waitForPersonalKeyBundleProcessLock(
	timeout time.Duration,
	tryLock func() (bool, error),
) error {
	deadline := time.Now().Add(timeout)
	for {
		acquired, err := tryLock()
		if err != nil {
			return err
		}
		if acquired {
			return nil
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("%w after %s", errPersonalKeyBundleLockTimeout, timeout)
		}
		if remaining < personalKeyBundleLockRetry {
			time.Sleep(remaining)
		} else {
			time.Sleep(personalKeyBundleLockRetry)
		}
	}
}
