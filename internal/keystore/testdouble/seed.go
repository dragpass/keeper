package testdouble

import (
	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/keychain"
)

// SeedDeviceKey puts key in the device key slot, whatever the slot holds, so
// a test starts from the state it names. Release code never overwrites a
// device key this way: it creates one with keychain.EnsureDeviceKey and
// replaces it through the key bundle rotation. The write does not take the
// keychain process lock or run the key bundle recovery; a test of either
// belongs in package keychain.
func SeedDeviceKey(store keychain.SecretStore, key string) error {
	return store.Set(config.Service, config.DeviceKey, key)
}

// SeedPersonalDeviceWrappedDEK puts wrapped in the device-wrapped DEK slot,
// whatever the slot holds and whether or not a device key is stored. Release
// code writes the slot through keychain.SealPersonalDeviceWrappedDEK,
// keychain.AdoptPersonalDeviceWrappedDEK and the key bundle rotation. Like
// SeedDeviceKey it takes no lock and runs no recovery.
func SeedPersonalDeviceWrappedDEK(store keychain.SecretStore, wrapped string) error {
	return store.Set(config.Service, config.PersonalDeviceWrappedDEK, wrapped)
}
