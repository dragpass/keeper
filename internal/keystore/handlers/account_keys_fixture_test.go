package handlers

import (
	"testing"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/recoverykey"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// A test account is its signing pair; the rest follows from it
// (testdouble.EncryptionPairOf).

// encryptionPublicOf is the PEM a server serves as the account's encryption
// key.
func encryptionPublicOf(signing *crypto.KeyPair) string {
	return testdouble.EncryptionPairOf(signing.PublicKey).PublicKey
}

// vouchFor is the account's statement for its encryption key.
func vouchFor(signing *crypto.KeyPair, accountID string) string {
	return testdouble.EncryptionKeySignature(signing, accountID)
}

// vouchedRecipient is the account as a recipient list names it.
func vouchedRecipient(signing *crypto.KeyPair, accountID string) proto.DEKRewrapRecipient {
	return proto.DEKRewrapRecipient{
		AccountID: accountID, PublicKey: signing.PublicKey,
		EncryptionPublicKey:    encryptionPublicOf(signing),
		EncryptionKeySignature: vouchFor(signing, accountID),
	}
}

// secondEncryptionKey is another encryption key the same signing key validly
// vouches for, which no honest account makes: its PEM and the statement.
func secondEncryptionKey(t *testing.T, signing *crypto.KeyPair, accountID string) (publicPEM, signature string) {
	t.Helper()
	pair, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	private, err := cryptotest.ParsePrivateKey(signing.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return pair.PublicKey, signTrust(t, private, proto.AccountEncryptionKeyCanonical(accountID,
		crypto.AccountKeyFingerprint([]byte(signing.PublicKey)),
		crypto.AccountKeyFingerprint([]byte(pair.PublicKey)), string(crypto.AccountEncryptionKey.Algorithm())))
}

// encryptionKeyOf is what a grant for the account whose signing public key is
// signingPEM is wrapped to.
func encryptionKeyOf(t *testing.T, signingPEM string) *crypto.PublicKey {
	t.Helper()
	key, err := cryptotest.ParsePublicKey(testdouble.EncryptionPairOf(signingPEM).PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return cryptotest.Public(key)
}

// encryptionPrivateOf opens a grant for that account.
func encryptionPrivateOf(t *testing.T, signingPEM string) *crypto.PrivateKey {
	t.Helper()
	key, err := cryptotest.ParsePrivateKey(testdouble.EncryptionPairOf(signingPEM).PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return cryptotest.Private(key)
}

// recoveryBundleOf is the plaintext of the account's recovery_wrapped_keeper.
func recoveryBundleOf(t *testing.T, signing *crypto.KeyPair) string {
	t.Helper()
	bundle, err := recoverykey.BuildBundle([]byte(signing.PrivateKey),
		[]byte(testdouble.EncryptionPairOf(signing.PublicKey).PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	return string(bundle)
}
