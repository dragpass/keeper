package testdouble

import (
	"encoding/base64"
	"sync"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// AccountID is the account of a fixture that does not care which one it is.
const AccountID = "11111111-2222-4333-8444-555555555555"

var (
	encryptionPairsMu sync.Mutex
	encryptionPairs   = map[string]*crypto.KeyPair{}

	encryptionKeySignaturesMu sync.Mutex
	encryptionKeySignatures   = map[encryptionKeySignatureKey]string{}
)

type encryptionKeySignatureKey struct{ signingPublicPEM, accountID string }

// EncryptionPairOf returns the encryption pair of the account whose signing
// public key PEM is given, the same one at every call. A test that holds an
// account's signing pair gets the rest of the account from it.
func EncryptionPairOf(signingPublicPEM string) *crypto.KeyPair {
	encryptionPairsMu.Lock()
	defer encryptionPairsMu.Unlock()
	if pair, ok := encryptionPairs[signingPublicPEM]; ok {
		return pair
	}
	pair, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		panic(err)
	}
	encryptionPairs[signingPublicPEM] = pair
	return pair
}

// EncryptionKeySignature is the signing pair's statement that
// EncryptionPairOf of it is accountID's encryption key, the same one at every
// call. An account signs it once and the server stores it; a second signature
// would be other bytes, since RSA-PSS is salted, and so another log leaf.
func EncryptionKeySignature(signing *crypto.KeyPair, accountID string) string {
	id := encryptionKeySignatureKey{signing.PublicKey, accountID}
	encryptionKeySignaturesMu.Lock()
	defer encryptionKeySignaturesMu.Unlock()
	if signature, ok := encryptionKeySignatures[id]; ok {
		return signature
	}
	signature := signEncryptionKey(signing, accountID)
	encryptionKeySignatures[id] = signature
	return signature
}

func signEncryptionKey(signing *crypto.KeyPair, accountID string) string {
	key, err := crypto.AccountSigningKey.ParsePrivate(signing.PrivateKey)
	if err != nil {
		panic(err)
	}
	signature, err := crypto.SignData(key, proto.AccountEncryptionKeyCanonical(accountID,
		crypto.AccountKeyFingerprint([]byte(signing.PublicKey)),
		crypto.AccountKeyFingerprint([]byte(EncryptionPairOf(signing.PublicKey).PublicKey)),
		string(crypto.AccountEncryptionKey.Algorithm())))
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(signature)
}

// AccountKeysOf completes a signing pair to the account's keys.
func AccountKeysOf(signing *crypto.KeyPair, accountID string) keychain.AccountKeys {
	encryption := EncryptionPairOf(signing.PublicKey)
	return keychain.AccountKeys{
		AccountID:            accountID,
		SigningPrivateKey:    signing.PrivateKey,
		SigningPublicKey:     signing.PublicKey,
		EncryptionPrivateKey: encryption.PrivateKey, EncryptionPublicKey: encryption.PublicKey,
		EncryptionKeySignature: EncryptionKeySignature(signing, accountID),
	}
}

// ActiveAccountKeyItems is what the keychain holds under each item name once
// the account's keys are active, for a store or a keyring file.
func ActiveAccountKeyItems(signing *crypto.KeyPair, accountID string) map[string]string {
	store := NewMemorySecretStore()
	if err := keychain.StagePendingAccountKeys(store, AccountKeysOf(signing, accountID)); err != nil {
		panic(err)
	}
	if promoted, err := keychain.PromotePendingKeypair(store); err != nil || !promoted {
		panic("account keys were not promoted")
	}
	items := map[string]string{}
	for _, name := range []string{
		config.DragPassKeeperPrivateKey, config.DragPassKeeperPublicKey,
		config.DragPassKeeperEncryptionPrivateKey, config.DragPassKeeperEncryptionPublicKey,
	} {
		value, err := store.Get(config.Service, name)
		if err != nil {
			panic(err)
		}
		items[name] = value
	}
	return items
}

// SaveActiveAccountKeys makes the account's keys the active ones of store.
func SaveActiveAccountKeys(store keychain.SecretStore, signing *crypto.KeyPair, accountID string) error {
	for name, value := range ActiveAccountKeyItems(signing, accountID) {
		if err := store.Set(config.Service, name, value); err != nil {
			return err
		}
	}
	return nil
}
