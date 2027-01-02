// account_keys.go — making one generation of an account's keys: the signing
// pair, the encryption pair, and the signing key's statement for the latter.

package handlers

import (
	"github.com/awnumar/memguard"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/recoverykey"
	"github.com/dragpass/keeper/internal/keystore/secure"
)

// newAccountKeys holds freshly generated keys, the private ones in protected
// memory. The caller calls destroy.
type newAccountKeys struct {
	accountID              string
	signingPrivate         *memguard.LockedBuffer
	signingPublicPEM       string
	encryptionPrivate      *memguard.LockedBuffer
	encryptionPublicPEM    string
	encryptionKeySignature string
}

func generateAccountKeys(accountID string) (*newAccountKeys, error) {
	signing, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		return nil, err
	}
	keys := &newAccountKeys{accountID: accountID, signingPublicPEM: signing.PublicKey}
	keys.signingPrivate = memguard.NewBufferFromBytes([]byte(signing.PrivateKey))
	secure.WipeString(&signing.PrivateKey)

	encryption, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		keys.destroy()
		return nil, err
	}
	keys.encryptionPublicPEM = encryption.PublicKey
	keys.encryptionPrivate = memguard.NewBufferFromBytes([]byte(encryption.PrivateKey))
	secure.WipeString(&encryption.PrivateKey)

	keys.encryptionKeySignature, err = signDataSecure(keys.signingPrivate, proto.AccountEncryptionKeyCanonical(
		accountID,
		crypto.AccountKeyFingerprint([]byte(keys.signingPublicPEM)),
		crypto.AccountKeyFingerprint([]byte(keys.encryptionPublicPEM)),
		string(crypto.AccountEncryptionKey.Algorithm()),
	))
	if err != nil {
		keys.destroy()
		return nil, err
	}
	return keys, nil
}

func (k *newAccountKeys) destroy() {
	k.signingPrivate.Destroy()
	if k.encryptionPrivate != nil {
		k.encryptionPrivate.Destroy()
	}
}

// stored is the form the keychain takes.
func (k *newAccountKeys) stored() keychain.AccountKeys {
	return keychain.AccountKeys{
		AccountID:              k.accountID,
		SigningPrivateKey:      string(k.signingPrivate.Bytes()),
		SigningPublicKey:       k.signingPublicPEM,
		EncryptionPrivateKey:   string(k.encryptionPrivate.Bytes()),
		EncryptionPublicKey:    k.encryptionPublicPEM,
		EncryptionKeySignature: k.encryptionKeySignature,
	}
}

// wrapRecoveryBundle encrypts both private keys and the commitment to the
// account's personal DEK under the RK24 wrap key
// (recovery_wrapped_keeper). The caller keeps and wipes its inputs.
func wrapRecoveryBundle(d Deps, wrapKey []byte, signingPrivate, encryptionPrivate *memguard.LockedBuffer, dekCommitment string) (string, error) {
	plaintext, err := recoverykey.BuildBundle(signingPrivate.Bytes(), encryptionPrivate.Bytes(), dekCommitment)
	if err != nil {
		return "", err
	}
	defer secure.Zeroize(plaintext)
	return crypto.AESGCMEncryptBase64(d.Random(), wrapKey, plaintext)
}

// useRecoveryBundle hands use the content of an opened recovery bundle: the
// two private keys, in protected memory for the length of the call, and the
// commitment to the account's personal DEK.
func useRecoveryBundle(plaintext []byte, use func(signingPrivate, encryptionPrivate *memguard.LockedBuffer, dekCommitment string) error) error {
	signingPEM, encryptionPEM, dekCommitment, err := recoverykey.ParseBundle(plaintext)
	if err != nil {
		return err
	}
	// NewBufferFromBytes wipes its source.
	signingPrivate := memguard.NewBufferFromBytes(signingPEM)
	defer signingPrivate.Destroy()
	encryptionPrivate := memguard.NewBufferFromBytes(encryptionPEM)
	defer encryptionPrivate.Destroy()
	return use(signingPrivate, encryptionPrivate, dekCommitment)
}

// activeKeyFailure answers a failed read of an active private key. An
// unfinished promotion has its own code, which tells the client what to
// resume; anything else is the caller's fallback.
func activeKeyFailure(err error, fallback proto.BaseResponse) proto.BaseResponse {
	switch errs.CodeForError(err) {
	case errs.ErrCodeAccountKeyRotationPending, errs.ErrCodeAccountKeyStaged:
		return errs.Response(err)
	}
	return fallback
}
