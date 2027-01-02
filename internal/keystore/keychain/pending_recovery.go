package keychain

import (
	"errors"

	"github.com/dragpass/keeper/config"
)

// A recovery's new account keys wait in their own pending slots until the
// server accepts them. Until then the active keys, the session code and every
// other slot stay as they were, so a recovery the server refuses, or one that
// never reaches the server, changes nothing a login depends on.

// ErrSessionCodeUnopened means a key was on hand but none of them opens the
// session code the server sent: the server accepted a key this device does not
// hold, so nothing is promoted.
var ErrSessionCodeUnopened = errors.New("session code does not open with any local key")

// StagePendingRecoveryKeypair replaces the recovery pending slots. A retried
// prepare overwrites only these. It refuses with ErrAccountKeyStaged while the
// promotion of the keys already there is unfinished.
func StagePendingRecoveryKeypair(store SecretStore, keys AccountKeys) error {
	return withPersonalKeyBundleLock(store, func() error {
		return pendingRecoveryAccountKeys.stageLocked(store, keys, ErrAccountKeyStaged)
	})
}

func GetPendingRecoveryPrivateKey(store SecretStore) (string, error) {
	return store.Get(config.Service, config.PendingRecoveryKeeperPrivateKey)
}

func GetPendingRecoveryPublicKey(store SecretStore) (string, error) {
	return store.Get(config.Service, config.PendingRecoveryKeeperPublicKey)
}

func DeletePendingRecoveryPrivateKey(store SecretStore) error {
	return store.Delete(config.Service, config.PendingRecoveryKeeperPrivateKey)
}

func DeletePendingRecoveryPublicKey(store SecretStore) error {
	return store.Delete(config.Service, config.PendingRecoveryKeeperPublicKey)
}

// HasPendingRecoveryKeypair reports a staged recovery the server has not yet
// been seen to accept. Half a staged slot is none: its prepare never answered,
// or its keys are already active.
func HasPendingRecoveryKeypair(store SecretStore) (bool, error) {
	var present bool
	err := withPersonalKeyBundleLock(store, func() error {
		var err error
		_, present, err = pendingRecoveryAccountKeys.read(store)
		return err
	})
	return present, err
}

// DiscardPendingRecoveryKeypair drops the staged keys only when they are the
// ones whose signing public key the caller names, so an abort cannot remove a
// later recovery's keys. Idempotent.
func DiscardPendingRecoveryKeypair(store SecretStore, publicKey string) (bool, error) {
	var discarded bool
	err := withPersonalKeyBundleLock(store, func() error {
		staged, err := GetPendingRecoveryPublicKey(store)
		if errors.Is(err, ErrSecretNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if staged != publicKey {
			return nil
		}
		if err := removeStagedAccountKeysLocked(store, pendingRecoveryAccountKeys, publicKey, ErrAccountKeyStaged); err != nil {
			return err
		}
		if err := deleteItem(store, config.PendingRecoveryPersonalDEKCommitment); err != nil {
			return err
		}
		discarded = true
		return nil
	})
	return discarded, err
}

// SessionCodeOpener decrypts the server's session code with one encryption
// private key PEM, or reports that the key does not open it.
type SessionCodeOpener func(privateKeyPEM string) (sessionCode string, opened bool)

// SessionCodeAcceptance says which local key the server's session code was
// encrypted to, and therefore which keypair this save made active.
type SessionCodeAcceptance string

const (
	SessionCodeAcceptedActive   SessionCodeAcceptance = "active"
	SessionCodeAcceptedRecovery SessionCodeAcceptance = "recovery"
	SessionCodeAcceptedSignup   SessionCodeAcceptance = "signup"
)

// AcceptSessionCode stores the server's session code and promotes the pending
// keys the server accepted. The server encrypts the session code to the
// encryption key it now holds for the account, so a pending slot becomes
// active, signing and encryption key together, only when the session code
// opens with its encryption key; a stale pending keypair left by an
// abandoned signup or recovery is never promoted by an unrelated save. The
// whole decision runs under the keychain process lock and a repeated save
// finds the promoted key active and changes nothing else.
func AcceptSessionCode(store SecretStore, open SessionCodeOpener) (SessionCodeAcceptance, string, error) {
	var accepted SessionCodeAcceptance
	var sessionCode string
	err := withPersonalKeyBundleLock(store, func() error {
		candidates := 0

		recovery, ok, err := pendingRecoveryAccountKeys.read(store)
		if err != nil {
			return err
		}
		if ok {
			candidates++
			if code, opened := open(recovery.EncryptionPrivateKey); opened {
				if err := activateStagedKeysLocked(store, SessionCodeAcceptedRecovery, recovery, code); err != nil {
					return err
				}
				// A signup DEK still pending belongs to an abandoned signup.
				if err := promotePendingSignupDEKLocked(store, false); err != nil {
					return err
				}
				if err := pendingRecoveryAccountKeys.remove(store); err != nil {
					return err
				}
				// After the slot: a repeated promotion needs the value as long
				// as the slot is there. One left over names other keys.
				_ = deleteItem(store, config.PendingRecoveryPersonalDEKCommitment)
				accepted, sessionCode = SessionCodeAcceptedRecovery, code
				return nil
			}
		}

		pending, ok, err := pendingAccountKeys.read(store)
		if err != nil {
			return err
		}
		if ok {
			candidates++
			if code, opened := open(pending.EncryptionPrivateKey); opened {
				if err := activateStagedKeysLocked(store, SessionCodeAcceptedSignup, pending, code); err != nil {
					return err
				}
				if err := promotePendingSignupDEKLocked(store, true); err != nil {
					return err
				}
				_ = pendingAccountKeys.remove(store)
				_ = deleteItem(store, config.PendingSignupPersonalDEKCommitment)
				_ = DeletePendingSignupPrepareInput(store)
				accepted, sessionCode = SessionCodeAcceptedSignup, code
				return nil
			}
		}

		active, err := GetEncryptionPrivateKeyForUse(store)
		if err == nil {
			candidates++
			if code, opened := open(active); opened {
				if err := promotePendingSignupDEKLocked(store, false); err != nil {
					return err
				}
				if err := SaveSessionCode(store, code); err != nil {
					return err
				}
				accepted, sessionCode = SessionCodeAcceptedActive, code
				return nil
			}
		} else if !errors.Is(err, ErrSecretNotFound) {
			return err
		}

		if candidates == 0 {
			return ErrSecretNotFound
		}
		return ErrSessionCodeUnopened
	})
	return accepted, sessionCode, err
}

// activateStagedKeysLocked writes the session code last: a crash before it
// leaves the pending slot in place, and the retried save opens it again and
// finishes. A rotation or a recovery staged a Key Transparency event under
// its signing key; it becomes known with the key, whichever way the key is
// promoted. A signup staged none.
func activateStagedKeysLocked(store SecretStore, stage SessionCodeAcceptance, keys AccountKeys, sessionCode string) error {
	pendingEventID, err := PendingKeyTransparencyEventID([]byte(keys.SigningPublicKey))
	if err != nil {
		return err
	}
	if err := PromoteKeyTransparencyEvent(store, pendingEventID); err != nil {
		return err
	}
	if err := promoteAccountKeys(store, keys); err != nil {
		return err
	}
	if err := promotePersonalDEKCommitmentLocked(store, stage, keys); err != nil {
		return err
	}
	return SaveSessionCode(store, sessionCode)
}

// StagedAccountKeypair is the account keys a recovery, a signup or a rotation
// staged and save_session_code has not promoted.
type StagedAccountKeypair struct {
	Stage SessionCodeAcceptance
	AccountKeys
}

// StagedAccountKeypairs reads the staged keys, the recovery's first: on one
// device a recovery is always the later of the two, since signup refuses a
// registered device. It only reads.
func StagedAccountKeypairs(store SecretStore) ([]StagedAccountKeypair, error) {
	var staged []StagedAccountKeypair
	err := withPersonalKeyBundleLock(store, func() error {
		for _, slot := range []struct {
			stage SessionCodeAcceptance
			keys  accountKeySlot
		}{
			{SessionCodeAcceptedRecovery, pendingRecoveryAccountKeys},
			{SessionCodeAcceptedSignup, pendingAccountKeys},
		} {
			keys, ok, err := slot.keys.read(store)
			if err != nil {
				return err
			}
			if ok {
				staged = append(staged, StagedAccountKeypair{Stage: slot.stage, AccountKeys: keys})
			}
		}
		return nil
	})
	return staged, err
}
