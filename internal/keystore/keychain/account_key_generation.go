// account_key_generation.go — which pairs of account keys this device made.
//
// The own-account monitor has to tell a pair of keys this device generated
// from one somebody else vouched for with the account's signing key. That the
// signing key is the active one does not settle it: that is exactly the case
// of a second encryption key under it. So every promotion leaves a record of
// its pair, and a record is kept after the pair is replaced, since the log
// keeps its events too.
//
// The record is also how a promotion that stopped before its first copy is
// told from keys that are only staged (promotionStopped).
//
// Not key material: two hashes of public keys.

package keychain

import (
	"encoding/json"
	"errors"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/crypto"
)

const accountKeyGenerationVersion = 1

type accountKeyGeneration struct {
	Version               int    `json:"v"`
	AccountID             string `json:"account_id"`
	SigningFingerprint    string `json:"signing_fingerprint"`
	EncryptionFingerprint string `json:"encryption_fingerprint"`
}

func (g accountKeyGeneration) check() error {
	if g.Version != accountKeyGenerationVersion || !isCanonicalKeyTransparencyAccountID(g.AccountID) ||
		!isSHA256Hex(g.SigningFingerprint) || !isSHA256Hex(g.EncryptionFingerprint) {
		return errors.New("account key generation record is malformed")
	}
	return nil
}

// AccountKeyGenerationAccount builds the keyring account name of the record
// for one signing key of an account.
func AccountKeyGenerationAccount(accountID, signingFingerprint string) string {
	return config.AccountKeyGenerationPrefix + accountID + ":" + signingFingerprint
}

func saveAccountKeyGeneration(store SecretStore, keys AccountKeys) error {
	record := accountKeyGeneration{
		Version: accountKeyGenerationVersion, AccountID: keys.AccountID,
		SigningFingerprint:    crypto.AccountKeyFingerprint([]byte(keys.SigningPublicKey)),
		EncryptionFingerprint: crypto.AccountKeyFingerprint([]byte(keys.EncryptionPublicKey)),
	}
	if err := record.check(); err != nil {
		return err
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return store.Set(config.Service, AccountKeyGenerationAccount(record.AccountID, record.SigningFingerprint), string(encoded))
}

// generationRecorded reports whether the record of exactly this pair is
// written, which is when its promotion began.
func generationRecorded(store SecretStore, keys AccountKeys) (bool, error) {
	fingerprint, found, err := GeneratedEncryptionKey(store, keys.AccountID, crypto.AccountKeyFingerprint([]byte(keys.SigningPublicKey)))
	return found && fingerprint == crypto.AccountKeyFingerprint([]byte(keys.EncryptionPublicKey)), err
}

// GeneratedEncryptionKey returns the fingerprint of the encryption key this
// device made together with the given signing key of accountID. found is false
// when this device made no such pair. A record that is malformed, or is not
// about the key it is stored under, is an error and never an answer.
func GeneratedEncryptionKey(store SecretStore, accountID, signingFingerprint string) (fingerprint string, found bool, err error) {
	raw, err := store.Get(config.Service, AccountKeyGenerationAccount(accountID, signingFingerprint))
	if errors.Is(err, ErrSecretNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	var record accountKeyGeneration
	if err := decodeStrictJSON(raw, &record); err != nil {
		return "", false, errors.New("account key generation record is malformed")
	}
	if err := record.check(); err != nil {
		return "", false, err
	}
	if record.AccountID != accountID || record.SigningFingerprint != signingFingerprint {
		return "", false, errors.New("account key generation record does not match its key")
	}
	return record.EncryptionFingerprint, true, nil
}
