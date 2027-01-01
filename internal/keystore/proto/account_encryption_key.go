// account_encryption_key.go — the statement by which an account's signing key
// vouches for its encryption key.
//
// A peer pins the signing key and wraps to the encryption key. The server
// relays both and is not trusted to choose either, so the encryption key
// counts only with this statement verified under the signing key the peer
// already accepted. The statement names that signing key, so it does not
// carry over to the account's next one.
//
// Contract: docs/protocol.md "An account's two keys".

package proto

import (
	"encoding/base64"
	"errors"
	"strings"

	"github.com/dragpass/keeper/internal/keystore/crypto"
)

const (
	accountEncryptionKeyDomain  = "dragpass.account-encryption-key"
	accountEncryptionKeyVersion = "1"

	// AccountEncryptionKeyAlg is the label of every account encryption key
	// this Keeper makes, and the only one it accepts.
	AccountEncryptionKeyAlg = string(crypto.RSAOAEPSHA256)
)

// ErrEncryptionKeyNotVouched: the encryption key has no statement, or its
// statement does not verify under the signing key it was presented with.
var ErrEncryptionKeyNotVouched = errors.New("the account's signing key does not vouch for this encryption key")

// AccountEncryptionKeyCanonical builds the signed string. ariadne and
// dragpass build the same one. The fingerprints are
// crypto.AccountKeyFingerprint of each key's PEM bytes.
func AccountEncryptionKeyCanonical(accountID, signingFingerprint, encryptionFingerprint, alg string) string {
	return strings.Join([]string{
		accountEncryptionKeyDomain, accountEncryptionKeyVersion,
		accountID, signingFingerprint, encryptionFingerprint, alg,
	}, "|")
}

// VerifyAccountEncryptionKey checks the statement for accountID, the two PEM
// texts and alg, and returns the encryption key only when it verifies under
// the signing key. A signing key that vouches for itself is refused: no key
// does both jobs. Every failure is ErrEncryptionKeyNotVouched: which part was
// wrong helps only the one who supplied it.
func VerifyAccountEncryptionKey(
	accountID, signingPublicKeyPEM, encryptionPublicKeyPEM, alg, signatureB64 string,
) (*crypto.EncryptionPublicKey, error) {
	if accountID == "" || alg != AccountEncryptionKeyAlg || signatureB64 == "" {
		return nil, ErrEncryptionKeyNotVouched
	}
	signingKey, err := crypto.AccountSigningKey.ParsePublic(signingPublicKeyPEM)
	if err != nil {
		return nil, ErrEncryptionKeyNotVouched
	}
	encryptionKey, err := crypto.AccountEncryptionKey.ParsePublic(encryptionPublicKeyPEM)
	if err != nil {
		return nil, ErrEncryptionKeyNotVouched
	}
	if encryptionKey.IsSigningKey(signingKey) {
		return nil, ErrEncryptionKeyNotVouched
	}
	signature, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		return nil, ErrEncryptionKeyNotVouched
	}
	canonical := AccountEncryptionKeyCanonical(accountID,
		crypto.AccountKeyFingerprint([]byte(signingPublicKeyPEM)),
		crypto.AccountKeyFingerprint([]byte(encryptionPublicKeyPEM)), alg)
	if crypto.VerifySignature(signingKey, canonical, signature) != nil {
		return nil, ErrEncryptionKeyNotVouched
	}
	return encryptionKey, nil
}
