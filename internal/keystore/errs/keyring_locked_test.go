package errs

import (
	"fmt"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/keychain"
)

// lv175 N3: a handler that answers a keyring failure through Response gives
// the client storage_failure, never internal_error or not_found.
func TestKeyringFailuresAreStorageFailures(t *testing.T) {
	for _, err := range []error{
		keychain.ErrKeyringLocked,
		keychain.ErrKeyringOutcomeUnknown,
		fmt.Errorf("read device key: %w", keychain.ErrKeyringLocked),
		fmt.Errorf("store seal key: %w", keychain.ErrKeyringOutcomeUnknown),
	} {
		if code := CodeForError(err); code != ErrCodeStorageFailure {
			t.Errorf("CodeForError(%v) = %q, want %q", err, code, ErrCodeStorageFailure)
		}
		if resp := Response(err); resp.ErrorCode != string(ErrCodeStorageFailure) {
			t.Errorf("Response(%v).ErrorCode = %q", err, resp.ErrorCode)
		}
	}
}
