package keychain

import "github.com/dragpass/keeper/config"

// What this package's tests use to put a value in a slot, or to read one
// back, where no release code does it that way. They are in a test file so
// that the package exports no writer of the device key or of the
// device-wrapped DEK that release code does not use. Tests of other packages
// seed through testdouble.

// SaveDeviceKey stores the device key (Base64-encoded 32B AES-GCM key),
// whatever the slot holds. Release code creates one with EnsureDeviceKey and
// replaces it through the key bundle rotation.
func SaveDeviceKey(store SecretStore, key string) error {
	return withPersonalKeyBundleLock(store, func() error {
		if err := recoverPersonalKeyBundleLocked(store); err != nil {
			return err
		}
		return saveDeviceKeyLocked(store, key)
	})
}

// SavePersonalDeviceWrappedDEK stores the device-wrapped DEK, whatever the
// slot holds and whether or not a device key is stored. Release code writes
// the slot through SealPersonalDeviceWrappedDEK,
// AdoptPersonalDeviceWrappedDEK and the key bundle rotation.
func SavePersonalDeviceWrappedDEK(store SecretStore, wrapped string) error {
	return withPersonalKeyBundleLock(store, func() error {
		if err := recoverPersonalKeyBundleLocked(store); err != nil {
			return err
		}
		return savePersonalDeviceWrappedDEKLocked(store, wrapped)
	})
}

// GetRootPublicKeyFingerprint returns the stored root fingerprint, or "" if
// missing. Release code writes the slot and does not read it.
func GetRootPublicKeyFingerprint(store SecretStore) (string, error) {
	val, err := store.Get(config.Service, config.DragPassServerRootPublicKeyFingerprint)
	if err != nil {
		// keyring's not-found can surface as various error types, so
		// normalize to an empty value.
		return "", nil
	}
	return val, nil
}
