package testdouble

import (
	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/keychain"
)

// SeedDeviceKey puts key in the device key slot, whatever the slot holds, so
// a test starts from the state it names. Release code never overwrites a
// device key this way: it creates one with keychain.EnsureDeviceKey and
// replaces it through the key bundle rotation. The write takes the keychain
// process lock; it does not run the key bundle recovery, so a test of a
// pending rotation belongs in package keychain.
func SeedDeviceKey(store keychain.SecretStore, key string) error {
	return keychain.WithKeychainProcessLock(store, func() error {
		return store.Set(config.Service, config.DeviceKey, key)
	})
}

// SeedPersonalDeviceWrappedDEK stores wrapped as the device master through
// keychain.SealPersonalDeviceWrappedDEK, the writer a release login uses,
// with a seal that returns wrapped as it is. The write therefore does what
// every release write of the slot does: it takes the keychain process lock,
// runs the key bundle recovery and invalidates the stored provenance. A
// device key must be stored first; without one it returns
// keychain.ErrNoDeviceKey and writes nothing.
func SeedPersonalDeviceWrappedDEK(store keychain.SecretStore, wrapped string) error {
	_, err := keychain.SealPersonalDeviceWrappedDEK(store, func(string) (string, error) {
		return wrapped, nil
	})
	return err
}
