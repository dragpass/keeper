package keychain

import (
	"errors"

	"github.com/dragpass/keeper/config"
)

// A signup stages its keypair in the pending slots and its DEK in the pending
// signup DEK slot. The input record next to them lets a retried prepare with
// the same input answer for the staged key instead of replacing it.

func SavePendingSignupPrepareInput(store SecretStore, record string) error {
	return store.Set(config.Service, config.PendingSignupPrepareInput, record)
}

func GetPendingSignupPrepareInput(store SecretStore) (string, error) {
	return store.Get(config.Service, config.PendingSignupPrepareInput)
}

func DeletePendingSignupPrepareInput(store SecretStore) error {
	return store.Delete(config.Service, config.PendingSignupPrepareInput)
}

// StagedSignupKeypair returns the signup keys in the pending slots, or
// ok=false when there are none. On a device with an active key the pending
// slots belong to a key rotation, never to a signup.
func StagedSignupKeypair(store SecretStore) (keys AccountKeys, ok bool, err error) {
	if _, activeErr := GetPrivateKey(store); activeErr == nil {
		return AccountKeys{}, false, nil
	} else if !errors.Is(activeErr, ErrSecretNotFound) {
		return AccountKeys{}, false, activeErr
	}
	return pendingAccountKeys.read(store)
}

// DiscardPendingSignup drops the staged signup keys, their DEK and the input
// record, only when the staged signing public key is the one named and the
// device has no active key. Idempotent.
func DiscardPendingSignup(store SecretStore, publicKey string) (bool, error) {
	keys, ok, err := StagedSignupKeypair(store)
	if err != nil || !ok || keys.SigningPublicKey != publicKey {
		return false, err
	}
	for _, drop := range []func(SecretStore) error{
		func(store SecretStore) error { _, err := RemovePendingAccountKeys(store); return err },
		DeletePendingSignupDeviceWrappedDEK, DeletePendingSignupPrepareInput,
		func(store SecretStore) error { return deleteItem(store, config.PendingSignupPersonalDEKCommitment) },
	} {
		if err := drop(store); err != nil && !errors.Is(err, ErrSecretNotFound) {
			return false, err
		}
	}
	return true, nil
}
