// account_keys.go — the account's two key pairs as one unit of storage.
//
// A slot (active, pending, pending recovery) is four keychain items: the
// signing pair, the encryption private key, and the encryption public record,
// which holds the public key together with the signing key's statement for it.
// A slot counts only when the four belong together; the statement is what
// shows that across items, because it names both public keys.
//
// Promotion records the pair (account_key_generation.go) and then copies a
// staged slot over the active one, item by item. There is no commit item: the
// staged slot stays until all four are written, so a promotion that stopped
// anywhere is repeated from it. From the record until the last item, every
// read for use below refuses the active items.

package keychain

import (
	"encoding/json"
	"errors"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

var (
	// ErrAccountKeyRotationPending: the active items do not belong together,
	// or dropping the staged keys would leave them so. The staged keys have
	// to be promoted first.
	ErrAccountKeyRotationPending = errors.New("a key rotation is not complete on this device")

	// ErrAccountKeyStaged is the same for a recovery's staged keys, which a
	// sign-in promotes.
	ErrAccountKeyStaged = errors.New("a recovery is not complete on this device")
)

// AccountKeys is one generation of an account's keys, PEM throughout.
// EncryptionKeySignature is the signing key's statement (Base64) that
// EncryptionPublicKey is AccountID's encryption key.
type AccountKeys struct {
	AccountID              string
	SigningPrivateKey      string
	SigningPublicKey       string
	EncryptionPrivateKey   string
	EncryptionPublicKey    string
	EncryptionKeySignature string
}

const accountEncryptionRecordVersion = 1

// accountEncryptionRecord is the value of an encryption public item.
type accountEncryptionRecord struct {
	Version   int    `json:"v"`
	AccountID string `json:"account_id"`
	PublicKey string `json:"public_key"`
	Alg       string `json:"alg"`
	Signature string `json:"signature"`
}

type accountKeySlot struct {
	signingPrivate, signingPublic, encryptionPrivate, encryptionPublic string
}

var (
	activeAccountKeys = accountKeySlot{
		signingPrivate:    config.DragPassKeeperPrivateKey,
		signingPublic:     config.DragPassKeeperPublicKey,
		encryptionPrivate: config.DragPassKeeperEncryptionPrivateKey,
		encryptionPublic:  config.DragPassKeeperEncryptionPublicKey,
	}
	pendingAccountKeys = accountKeySlot{
		signingPrivate:    config.PendingDragPassKeeperPrivateKey,
		signingPublic:     config.PendingDragPassKeeperPublicKey,
		encryptionPrivate: config.PendingDragPassKeeperEncryptionPrivateKey,
		encryptionPublic:  config.PendingDragPassKeeperEncryptionPublicKey,
	}
	pendingRecoveryAccountKeys = accountKeySlot{
		signingPrivate:    config.PendingRecoveryKeeperPrivateKey,
		signingPublic:     config.PendingRecoveryKeeperPublicKey,
		encryptionPrivate: config.PendingRecoveryKeeperEncryptionPrivateKey,
		encryptionPublic:  config.PendingRecoveryKeeperEncryptionPublicKey,
	}
)

type accountKeyItem struct{ name, value string }

// items lists the slot's four items in the order they are written. The
// signing private key is last: a device counts as registered by it, so a
// signup whose promotion stopped still reads as a staged signup.
func (s accountKeySlot) items(keys AccountKeys) ([]accountKeyItem, error) {
	record, err := json.Marshal(accountEncryptionRecord{
		Version: accountEncryptionRecordVersion, AccountID: keys.AccountID,
		PublicKey: keys.EncryptionPublicKey, Alg: string(crypto.AccountEncryptionKey.Algorithm()),
		Signature: keys.EncryptionKeySignature,
	})
	if err != nil {
		return nil, err
	}
	return []accountKeyItem{
		{s.encryptionPrivate, keys.EncryptionPrivateKey},
		{s.encryptionPublic, string(record)},
		{s.signingPublic, keys.SigningPublicKey},
		{s.signingPrivate, keys.SigningPrivateKey},
	}, nil
}

// write stores keys in the slot. after runs after each item, with how many
// are written.
func (s accountKeySlot) write(store SecretStore, keys AccountKeys, after func(written int)) error {
	if err := keys.check(); err != nil {
		return err
	}
	items, err := s.items(keys)
	if err != nil {
		return err
	}
	for i, item := range items {
		if err := store.Set(config.Service, item.name, item.value); err != nil {
			return err
		}
		if after != nil {
			after(i + 1)
		}
	}
	return nil
}

// read returns the slot's keys, or ok=false when the slot is empty or its
// items do not belong together. A staged slot is in that state only when its
// staging or its removal stopped halfway, so nothing depends on it.
func (s accountKeySlot) read(store SecretStore) (keys AccountKeys, ok bool, err error) {
	values := [4]string{}
	for i, name := range []string{s.signingPrivate, s.signingPublic, s.encryptionPrivate, s.encryptionPublic} {
		value, err := store.Get(config.Service, name)
		if errors.Is(err, ErrSecretNotFound) || (err == nil && value == "") {
			return AccountKeys{}, false, nil
		}
		if err != nil {
			return AccountKeys{}, false, err
		}
		values[i] = value
	}
	record, err := decodeAccountEncryptionRecord(values[3])
	if err != nil {
		return AccountKeys{}, false, nil
	}
	keys = AccountKeys{
		AccountID:         record.AccountID,
		SigningPrivateKey: values[0], SigningPublicKey: values[1],
		EncryptionPrivateKey: values[2], EncryptionPublicKey: record.PublicKey,
		EncryptionKeySignature: record.Signature,
	}
	if keys.check() != nil {
		return AccountKeys{}, false, nil
	}
	return keys, true, nil
}

// remove deletes the slot's items, every one even when a delete fails, and
// returns the first failure. Absence is not one.
func (s accountKeySlot) remove(store SecretStore) error {
	var first error
	for _, name := range []string{s.signingPrivate, s.encryptionPrivate, s.signingPublic, s.encryptionPublic} {
		if err := store.Delete(config.Service, name); err != nil && !errors.Is(err, ErrSecretNotFound) && first == nil {
			first = err
		}
	}
	return first
}

// activeItemsOf counts how many of the active items are keys' own, and how
// many there are.
func activeItemsOf(store SecretStore, keys AccountKeys) (same, all int, err error) {
	items, err := activeAccountKeys.items(keys)
	if err != nil {
		return 0, 0, err
	}
	for _, item := range items {
		value, err := store.Get(config.Service, item.name)
		if err != nil && !errors.Is(err, ErrSecretNotFound) {
			return 0, 0, err
		}
		if err == nil && value == item.value {
			same++
		}
	}
	return same, len(items), nil
}

// promotionStopped reports that promoting this staged slot began and did not
// finish: the record of its generation is written and the active items are not
// all its own. A promotion begins only for keys the server holds, so removing
// the slot then would lose the only complete set of the account's keys.
//
// The record alone is enough. Before the first copy the active items are still
// the whole pair the server has replaced.
func (s accountKeySlot) promotionStopped(store SecretStore) (bool, error) {
	keys, ok, err := s.read(store)
	if err != nil || !ok {
		return false, err
	}
	same, all, err := activeItemsOf(store, keys)
	if err != nil || same > 0 {
		return same < all && err == nil, err
	}
	return generationRecorded(store, keys)
}

// stageLocked replaces the slot's keys. It refuses with refusal while their
// promotion is unfinished: the slot is then the only complete set here, and
// the server holds those keys. Another slot's unfinished promotion does not
// matter, since that slot is not touched.
func (s accountKeySlot) stageLocked(store SecretStore, keys AccountKeys, refusal error) error {
	stopped, err := s.promotionStopped(store)
	if err != nil {
		return err
	}
	if stopped {
		return refusal
	}
	return s.write(store, keys, nil)
}

// promoteAccountKeys records that this device made the staged keys and copies
// them over the active items. The caller removes the staged slot afterwards.
//
// The record comes first, so there is no active pair without one: a promotion
// that stopped after it is repeated from the staged slot and writes the same
// record again. Keys that do not belong together get none. From the record on
// the promotion counts as begun (promotionStopped).
func promoteAccountKeys(store SecretStore, keys AccountKeys) error {
	if err := keys.check(); err != nil {
		return err
	}
	if err := removeFinishedSlots(store, keys); err != nil {
		return err
	}
	if err := saveAccountKeyGeneration(store, keys); err != nil {
		return err
	}
	crashAt(CrashAccountKeyPromotionAfter(0))
	return activeAccountKeys.write(store, keys, func(written int) {
		crashAt(CrashAccountKeyPromotionAfter(written))
	})
}

// removeFinishedSlots drops a staged slot whose own promotion finished but
// which was not removed then, as after a crash in between. Once other keys are
// active, its record would make that promotion look unfinished for good. The
// slot of the keys being promoted is the caller's.
func removeFinishedSlots(store SecretStore, promoting AccountKeys) error {
	for _, slot := range []accountKeySlot{pendingRecoveryAccountKeys, pendingAccountKeys} {
		keys, ok, err := slot.read(store)
		if err != nil {
			return err
		}
		if !ok || keys == promoting {
			continue
		}
		same, all, err := activeItemsOf(store, keys)
		if err != nil {
			return err
		}
		if same == all {
			if err := slot.remove(store); err != nil {
				return err
			}
		}
	}
	return nil
}

func decodeAccountEncryptionRecord(raw string) (accountEncryptionRecord, error) {
	var record accountEncryptionRecord
	if err := decodeStrictJSON(raw, &record); err != nil ||
		record.Version != accountEncryptionRecordVersion || !crypto.AccountEncryptionKey.Accepts(record.Alg) {
		return accountEncryptionRecord{}, errors.New("account encryption key record is malformed")
	}
	return record, nil
}

// check reports whether the keys belong together: each private key is the
// other half of its public key, and the signing key vouches for the
// encryption key.
func (k AccountKeys) check() error {
	if err := signingPairMatches(k.SigningPrivateKey, k.SigningPublicKey); err != nil {
		return err
	}
	encryptionKey, err := proto.VerifyAccountEncryptionKey(k.AccountID, k.SigningPublicKey,
		k.EncryptionPublicKey, string(crypto.AccountEncryptionKey.Algorithm()), k.EncryptionKeySignature)
	if err != nil {
		return err
	}
	return encryptionPrivateKeyMatches(k.EncryptionPrivateKey, encryptionKey)
}

var errAccountKeysMismatch = errors.New("the account keys do not belong together")

func signingPairMatches(privateKeyPEM, publicKeyPEM string) error {
	public, err := crypto.AccountSigningKey.ParsePublic(publicKeyPEM)
	if err != nil {
		return errAccountKeysMismatch
	}
	private, err := crypto.AccountSigningKey.ParsePrivate(privateKeyPEM)
	if err != nil {
		return errAccountKeysMismatch
	}
	defer private.Wipe()
	if !private.Public().Equal(public) {
		return errAccountKeysMismatch
	}
	return nil
}

func encryptionPrivateKeyMatches(privateKeyPEM string, public *crypto.EncryptionPublicKey) error {
	private, err := crypto.AccountEncryptionKey.ParsePrivate(privateKeyPEM)
	if err != nil {
		return errAccountKeysMismatch
	}
	defer private.Wipe()
	if !private.Public().Equal(public) {
		return errAccountKeysMismatch
	}
	return nil
}

// AccountPublicKeys is the public half of one generation. The encryption key
// is there only when the signing key vouches for it.
type AccountPublicKeys struct {
	Signing    *crypto.SigningPublicKey
	Encryption *crypto.EncryptionPublicKey
}

// publicKeys reads the slot's public half. It returns ErrSecretNotFound when
// there is no signing public key and errAccountKeysMismatch when the
// encryption record is missing or is not vouched for by it.
func (s accountKeySlot) publicKeys(store SecretStore) (AccountPublicKeys, error) {
	signingPEM, err := store.Get(config.Service, s.signingPublic)
	if err != nil {
		return AccountPublicKeys{}, err
	}
	raw, err := store.Get(config.Service, s.encryptionPublic)
	if errors.Is(err, ErrSecretNotFound) {
		return AccountPublicKeys{}, errAccountKeysMismatch
	}
	if err != nil {
		return AccountPublicKeys{}, err
	}
	record, err := decodeAccountEncryptionRecord(raw)
	if err != nil {
		return AccountPublicKeys{}, errAccountKeysMismatch
	}
	encryption, err := proto.VerifyAccountEncryptionKey(record.AccountID, signingPEM,
		record.PublicKey, record.Alg, record.Signature)
	if err != nil {
		return AccountPublicKeys{}, errAccountKeysMismatch
	}
	signing, err := crypto.AccountSigningKey.ParsePublic(signingPEM)
	if err != nil {
		return AccountPublicKeys{}, errAccountKeysMismatch
	}
	return AccountPublicKeys{Signing: signing, Encryption: encryption}, nil
}

// refuseMixedActiveKeys turns a mismatch of the active items into the refusal
// that names what the client resumes: a recovery when one is staged, else the
// rotation.
func refuseMixedActiveKeys(store SecretStore, err error) error {
	if !errors.Is(err, errAccountKeysMismatch) {
		return err
	}
	if _, stagedErr := GetPendingRecoveryPrivateKey(store); stagedErr == nil {
		return ErrAccountKeyStaged
	}
	return ErrAccountKeyRotationPending
}

// refuseStoppedPromotion reports a promotion that began and did not finish, as
// errAccountKeysMismatch. The items a reader looked at can still belong
// together then. Before the first write they are the whole pair the server has
// already replaced, and after it only the encryption private key is new, and
// the public half names a key nobody here can open with any more.
//
// A reader calls it after its own reads. A promotion another process begins
// later then counts as later than the whole read. Without a staged slot it
// costs one read per slot.
func refuseStoppedPromotion(store SecretStore) error {
	for _, slot := range []accountKeySlot{pendingRecoveryAccountKeys, pendingAccountKeys} {
		stopped, err := slot.promotionStopped(store)
		if err != nil {
			return err
		}
		if stopped {
			return errAccountKeysMismatch
		}
	}
	return nil
}

// GetActivePublicKeys returns the active public keys. While a promotion is
// unfinished it refuses, as the two private key readers below do.
func GetActivePublicKeys(store SecretStore) (AccountPublicKeys, error) {
	keys, err := activeAccountKeys.publicKeys(store)
	if err == nil {
		err = refuseStoppedPromotion(store)
	}
	if err != nil {
		return AccountPublicKeys{}, refuseMixedActiveKeys(store, err)
	}
	return keys, nil
}

// GetPendingPublicKeys returns the public keys a rotation staged, or
// ErrSecretNotFound when no usable set is staged.
func GetPendingPublicKeys(store SecretStore) (AccountPublicKeys, error) {
	keys, err := pendingAccountKeys.publicKeys(store)
	if errors.Is(err, errAccountKeysMismatch) {
		return AccountPublicKeys{}, ErrSecretNotFound
	}
	return keys, err
}

// GetSigningPrivateKeyForUse returns the active signing private key PEM once
// it is shown to be of the same generation as the encryption key record and no
// promotion is unfinished. The caller moves it to protected memory.
// ErrSecretNotFound means the device holds no account key.
func GetSigningPrivateKeyForUse(store SecretStore) (string, error) {
	privateKey, err := GetPrivateKey(store)
	if err != nil {
		return "", err
	}
	public, err := activeAccountKeys.publicKeys(store)
	if errors.Is(err, ErrSecretNotFound) {
		err = errAccountKeysMismatch
	}
	if err == nil {
		var private *crypto.SigningPrivateKey
		if private, err = crypto.AccountSigningKey.ParsePrivate(privateKey); err != nil ||
			!private.Public().Equal(public.Signing) {
			err = errAccountKeysMismatch
		}
		private.Wipe()
	}
	if err == nil {
		err = refuseStoppedPromotion(store)
	}
	if err != nil {
		return "", refuseMixedActiveKeys(store, err)
	}
	return privateKey, nil
}

// GetEncryptionPrivateKeyForUse is the same for the active encryption private
// key, checked against the record the signing public key vouches for.
func GetEncryptionPrivateKeyForUse(store SecretStore) (string, error) {
	public, err := activeAccountKeys.publicKeys(store)
	if err != nil {
		return "", refuseMixedActiveKeys(store, err)
	}
	privateKey, err := store.Get(config.Service, config.DragPassKeeperEncryptionPrivateKey)
	if err == nil {
		err = encryptionPrivateKeyMatches(privateKey, public.Encryption)
	} else if errors.Is(err, ErrSecretNotFound) {
		err = errAccountKeysMismatch
	}
	if err == nil {
		err = refuseStoppedPromotion(store)
	}
	if err != nil {
		return "", refuseMixedActiveKeys(store, err)
	}
	return privateKey, nil
}
