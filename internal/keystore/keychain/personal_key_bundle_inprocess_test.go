package keychain

import (
	"errors"
	"testing"
	"time"
)

// An in-process caller waits for the keychain process lock no longer than
// another process would (lv175 W5): a holder stuck in a slow keyring call no
// longer parks every other in-process caller without limit.
func TestKeychainProcessLockInProcessWaitIsBounded(t *testing.T) {
	restore := personalKeyBundleInProcessTimeout
	personalKeyBundleInProcessTimeout = 50 * time.Millisecond
	t.Cleanup(func() { personalKeyBundleInProcessTimeout = restore })

	store := NewMemorySecretStore()
	holding := make(chan struct{})
	release := make(chan struct{})
	holderDone := make(chan error, 1)
	go func() {
		holderDone <- WithKeychainProcessLock(store, func() error {
			close(holding)
			<-release
			return nil
		})
	}()
	<-holding

	second := make(chan error, 1)
	go func() {
		second <- WithKeychainProcessLock(store, func() error { return nil })
	}()
	select {
	case err := <-second:
		if !errors.Is(err, errPersonalKeyBundleLockTimeout) {
			t.Fatalf("second in-process acquire while held: err=%v, want errPersonalKeyBundleLockTimeout", err)
		}
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("second in-process acquire waited without limit while the lock was held")
	}

	close(release)
	if err := <-holderDone; err != nil {
		t.Fatalf("holder: %v", err)
	}
	ran := false
	if err := WithKeychainProcessLock(store, func() error { ran = true; return nil }); err != nil || !ran {
		t.Fatalf("acquire after release: err=%v ran=%v", err, ran)
	}
}
