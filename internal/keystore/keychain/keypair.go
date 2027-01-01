package keychain

import "github.com/dragpass/keeper/config"

// SavePrivateKey stores the active account signing private key PEM alone.
// Only tests call it and SavePublicKey, to start from a given state: release
// code writes the account's keys as one set (account_keys.go).
func SavePrivateKey(store SecretStore, privateKey string) error {
	return store.Set(config.Service, config.DragPassKeeperPrivateKey, privateKey)
}

// GetPrivateKey returns the active account signing private key PEM. It tells
// whether the device holds an account key; to sign with it, read it through
// GetSigningPrivateKeyForUse.
func GetPrivateKey(store SecretStore) (string, error) {
	return store.Get(config.Service, config.DragPassKeeperPrivateKey)
}

// DeletePrivateKey removes the active account signing private key PEM.
func DeletePrivateKey(store SecretStore) error {
	return store.Delete(config.Service, config.DragPassKeeperPrivateKey)
}

// SavePublicKey stores the active account signing public key PEM alone.
func SavePublicKey(store SecretStore, publicKey string) error {
	return store.Set(config.Service, config.DragPassKeeperPublicKey, publicKey)
}

// GetPublicKey returns the active account signing public key PEM.
func GetPublicKey(store SecretStore) (string, error) {
	return store.Get(config.Service, config.DragPassKeeperPublicKey)
}

// DeletePublicKey removes the active account signing public key PEM.
func DeletePublicKey(store SecretStore) error {
	return store.Delete(config.Service, config.DragPassKeeperPublicKey)
}
