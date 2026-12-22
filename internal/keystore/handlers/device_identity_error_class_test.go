package handlers

import (
	"errors"
	"fmt"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// lv211: the log line of a device identity action names which keychain
// failure it met, so a lock held by another Keeper process can be told from
// a keyring failure. The class is the only thing logged: never the store's
// own text.
func TestDeviceIdentityErrorClass_NamesTheKeychainFailure(t *testing.T) {
	cases := map[string]struct {
		err  error
		want string
	}{
		"process lock timeout":  {fmt.Errorf("acquire: %w", keychain.ErrProcessLockTimeout), "keychain lock timeout"},
		"keyring locked":        {fmt.Errorf("set: %w", keychain.ErrKeyringLocked), "keyring locked"},
		"write outcome unknown": {fmt.Errorf("set: %w", keychain.ErrKeyringOutcomeUnknown), "keyring write outcome unknown"},
		"any other store error": {errors.New("backend refused " + deviceKeySentinelB64), "keychain"},
		"a record error":        {keychain.ErrInvalidAccountBinding, "invalid account binding"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := deviceIdentityErrorClass(tc.err); got != tc.want {
				t.Fatalf("class = %q, want %q", got, tc.want)
			}
		})
	}
}

type lockedSetStore struct{ *testdouble.MemorySecretStore }

func (lockedSetStore) Set(string, string, string) error { return keychain.ErrKeyringLocked }

func TestAccountBindingSet_LogsTheKeychainFailureItMet(t *testing.T) {
	deps, log, store := newTestDeps(t)
	seedActiveKeypairForRotateTest(t, store)
	deps.Store = lockedSetStore{store}

	resp := HandleAccountBindingSet(deps, proto.AccountBindingSetRequest{AccountID: leafTestAccountID, Alias: identityTestAlias})
	if resp.Success {
		t.Fatal("the binding was written through a store that refuses writes")
	}
	if !log.Contains("account binding set error: keyring locked") {
		t.Fatal("the log does not name the locked keyring")
	}
}
