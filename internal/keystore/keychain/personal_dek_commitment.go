// personal_dek_commitment.go — which personal DEK is the account's.
//
// The DEK is made once, at signup, and never changes: a password change wraps
// the same one again. Its slot is no evidence of that, because whoever can
// call Keeper can hand it a password wrap of their own. So Keeper keeps a hash
// of the true DEK, which only a signup or a recovery sets, and compares.
//
// A signup or a recovery stages the value with the account keys it belongs to
// (named by the signing key's fingerprint), and their promotion makes both
// active. The hash reveals nothing: the DEK is 32 random bytes.

package keychain

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/crypto"
)

var (
	// ErrPersonalDEKMismatch: the DEK is not the account's.
	ErrPersonalDEKMismatch = errors.New("this is not the account's personal key")

	errPersonalDEKCommitment = errors.New("personal DEK commitment is malformed")
)

const personalDEKCommitmentVersion = 1

type personalDEKCommitment struct {
	Version   int    `json:"v"`
	AccountID string `json:"account_id"`
	// SigningFingerprint names the staged keys the value belongs to. The
	// active record has none: a rotation changes the keys and not the DEK.
	SigningFingerprint string `json:"signing_fingerprint,omitempty"`
	Commitment         string `json:"commitment"`
}

// PersonalDEKCommitment is the value for one account's DEK.
func PersonalDEKCommitment(accountID string, dek []byte) string {
	hash := sha256.New()
	hash.Write([]byte("dragpass.personaldek.commitment|1|" + accountID + "|"))
	hash.Write(dek)
	return hex.EncodeToString(hash.Sum(nil))
}

// GetPersonalDEKCommitment returns accountID's value, or ErrSecretNotFound
// when this device has none for that account.
func GetPersonalDEKCommitment(store SecretStore, accountID string) (string, error) {
	record, err := readPersonalDEKCommitment(store, config.PersonalDEKCommitment)
	if err != nil {
		return "", err
	}
	if record.AccountID != accountID {
		return "", ErrSecretNotFound
	}
	return record.Commitment, nil
}

// CheckPersonalDEK refuses a DEK that is not the one this device's account
// has, with ErrPersonalDEKMismatch. Without a commitment there is nothing to
// compare with and every DEK passes; the re-issue of a recovery key, which
// relies on the commitment, refuses then.
func CheckPersonalDEK(store SecretStore, dek []byte) error {
	record, err := readPersonalDEKCommitment(store, config.PersonalDEKCommitment)
	if errors.Is(err, ErrSecretNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(record.Commitment), []byte(record.Commitment)) != 1 {
		return ErrPersonalDEKMismatch
	}
	return nil
}

// StagePendingSignupDEKCommitment and StagePendingRecoveryDEKCommitment stage
// the value for the keys already staged by a signup or a recovery.
func StagePendingSignupDEKCommitment(store SecretStore, accountID, signingPublicKey, commitment string) error {
	return stagePersonalDEKCommitment(store, config.PendingSignupPersonalDEKCommitment, accountID, signingPublicKey, commitment)
}

func StagePendingRecoveryDEKCommitment(store SecretStore, accountID, signingPublicKey, commitment string) error {
	return stagePersonalDEKCommitment(store, config.PendingRecoveryPersonalDEKCommitment, accountID, signingPublicKey, commitment)
}

func stagePersonalDEKCommitment(store SecretStore, item, accountID, signingPublicKey, commitment string) error {
	return withPersonalKeyBundleLock(store, func() error {
		return writePersonalDEKCommitment(store, item, personalDEKCommitment{
			Version: personalDEKCommitmentVersion, AccountID: accountID,
			SigningFingerprint: crypto.AccountKeyFingerprint([]byte(signingPublicKey)), Commitment: commitment,
		})
	})
}

// promotePersonalDEKCommitmentLocked makes the value staged with keys the
// active one. The caller promotes the keys first and removes their slot only
// afterwards, so a stop in between is repeated from that slot, and a re-issue
// is refused until then.
//
// Keys a rotation staged have no value and change nothing. A recovery always
// has one; without it the old value may be another account's, and none is
// better than a wrong one.
func promotePersonalDEKCommitmentLocked(store SecretStore, stage SessionCodeAcceptance, keys AccountKeys) error {
	if stage != "" {
		return nil
	}
	item := config.PendingSignupPersonalDEKCommitment
	if stage == SessionCodeAcceptedRecovery {
		item = config.PendingRecoveryPersonalDEKCommitment
	}
	staged, err := readPersonalDEKCommitment(store, item)
	if err != nil && !errors.Is(err, ErrSecretNotFound) {
		return err
	}
	if err == nil && staged.AccountID == keys.AccountID &&
		staged.SigningFingerprint == crypto.AccountKeyFingerprint([]byte(keys.SigningPublicKey)) {
		staged.SigningFingerprint = ""
		return writePersonalDEKCommitment(store, config.PersonalDEKCommitment, staged)
	}
	if stage == SessionCodeAcceptedRecovery {
		return deleteItem(store, config.PersonalDEKCommitment)
	}
	return nil
}

func readPersonalDEKCommitment(store SecretStore, item string) (personalDEKCommitment, error) {
	raw, err := store.Get(config.Service, item)
	if err != nil {
		return personalDEKCommitment{}, err
	}
	var record personalDEKCommitment
	if err := decodeStrictJSON(raw, &record); err != nil || record.Version != personalDEKCommitmentVersion ||
		record.AccountID == "" || !isSHA256Hex(record.Commitment) {
		return personalDEKCommitment{}, errPersonalDEKCommitment
	}
	return record, nil
}

func writePersonalDEKCommitment(store SecretStore, item string, record personalDEKCommitment) error {
	if record.AccountID == "" || !isSHA256Hex(record.Commitment) {
		return errPersonalDEKCommitment
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return store.Set(config.Service, item, string(encoded))
}

func deleteItem(store SecretStore, item string) error {
	if err := store.Delete(config.Service, item); err != nil && !errors.Is(err, ErrSecretNotFound) {
		return err
	}
	return nil
}
