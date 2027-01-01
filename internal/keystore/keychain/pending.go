package keychain

import "github.com/dragpass/keeper/config"

// SavePendingPrivateKey stores the pending signing private key PEM alone. Only
// tests call it and SavePendingPublicKey; release code stages the account's
// keys as one set (StagePendingAccountKeys).
func SavePendingPrivateKey(store SecretStore, privateKey string) error {
	return store.Set(config.Service, config.PendingDragPassKeeperPrivateKey, privateKey)
}

// GetPendingPrivateKey returns the pending signing private key PEM.
func GetPendingPrivateKey(store SecretStore) (string, error) {
	return store.Get(config.Service, config.PendingDragPassKeeperPrivateKey)
}

// DeletePendingPrivateKey removes the pending signing private key PEM.
func DeletePendingPrivateKey(store SecretStore) error {
	return store.Delete(config.Service, config.PendingDragPassKeeperPrivateKey)
}

// SavePendingPublicKey stores the pending signing public key PEM.
func SavePendingPublicKey(store SecretStore, publicKey string) error {
	return store.Set(config.Service, config.PendingDragPassKeeperPublicKey, publicKey)
}

// GetPendingPublicKey returns the pending signing public key PEM.
func GetPendingPublicKey(store SecretStore) (string, error) {
	return store.Get(config.Service, config.PendingDragPassKeeperPublicKey)
}

// DeletePendingPublicKey removes the pending signing public key PEM.
func DeletePendingPublicKey(store SecretStore) error {
	return store.Delete(config.Service, config.PendingDragPassKeeperPublicKey)
}

// StagePendingAccountKeys replaces the keys staged by a signup or a key
// rotation. It refuses with ErrAccountKeyRotationPending while the promotion
// of those already there is unfinished.
func StagePendingAccountKeys(store SecretStore, keys AccountKeys) error {
	return withPersonalKeyBundleLock(store, func() error {
		return pendingAccountKeys.stageLocked(store, keys, ErrAccountKeyRotationPending)
	})
}

// RemovePendingAccountKeys drops the keys staged by a signup or a key
// rotation and the Key Transparency event staged with them, and reports
// whether there was anything to drop. Idempotent. It refuses with
// ErrAccountKeyRotationPending while their promotion is unfinished: the
// staged slot is then the only complete set, and promotion starts only after
// the server accepted it.
func RemovePendingAccountKeys(store SecretStore) (removed bool, err error) {
	err = withPersonalKeyBundleLock(store, func() error {
		_, privErr := GetPendingPrivateKey(store)
		publicKey, pubErr := GetPendingPublicKey(store)
		removed = privErr == nil || pubErr == nil
		return removeStagedAccountKeysLocked(store, pendingAccountKeys, publicKey, ErrAccountKeyRotationPending)
	})
	return removed && err == nil, err
}

func removeStagedAccountKeysLocked(store SecretStore, slot accountKeySlot, signingPublicKey string, refusal error) error {
	stopped, err := slot.promotionStopped(store)
	if err != nil {
		return err
	}
	if stopped {
		return refusal
	}
	if signingPublicKey != "" {
		pendingEventID, err := PendingKeyTransparencyEventID([]byte(signingPublicKey))
		if err != nil {
			return err
		}
		if err := DeletePendingKeyTransparencyEvent(store, pendingEventID); err != nil {
			return err
		}
	}
	return slot.remove(store)
}

// PromotePendingKeypair copies the staged signing and encryption keys to the
// active slot.
//
// Returns (true, nil) when a complete staged set was promoted; its slot is
// then best-effort cleared (errors swallowed: the active slot is the source
// of truth from this point on, and a repeated promotion gives the same
// result).
//
// Returns (false, nil) when no complete set is staged (no rotation in
// progress).
//
// Returns (false, err) on a read or a Set failure. The staged slot is then
// still complete and the promotion can be repeated.
func PromotePendingKeypair(store SecretStore) (bool, error) {
	promoted := false
	err := withPersonalKeyBundleLock(store, func() error {
		keys, ok, err := pendingAccountKeys.read(store)
		if err != nil || !ok {
			return err
		}
		if err := promoteAccountKeys(store, keys); err != nil {
			return err
		}
		_ = pendingAccountKeys.remove(store)
		promoted = true
		return nil
	})
	return promoted, err
}
