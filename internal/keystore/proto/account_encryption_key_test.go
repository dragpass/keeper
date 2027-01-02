package proto

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/crypto"
)

// The vector ariadne and dragpass assert byte for byte too.
func TestAccountEncryptionKeyCanonicalVector(t *testing.T) {
	got := AccountEncryptionKeyCanonical("11111111-2222-4333-8444-555555555555",
		strings.Repeat("a", 64), strings.Repeat("b", 64), "rsa-oaep-sha256-2048")
	const want = "dragpass.account-encryption-key|1|11111111-2222-4333-8444-555555555555|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb|rsa-oaep-sha256-2048"
	if got != want {
		t.Fatalf("canonical = %q\nwant        %q", got, want)
	}
	if label := crypto.AccountEncryptionKey.Algorithm(); label != "rsa-oaep-sha256-2048" {
		t.Fatalf("label = %q", label)
	}
}

func TestVerifyAccountEncryptionKey(t *testing.T) {
	const account, otherAccount = "11111111-2222-4333-8444-555555555555", "11111111-2222-4333-8444-666666666666"
	const label = "rsa-oaep-sha256-2048"
	pair := func() *crypto.KeyPair {
		kp, err := crypto.GenerateRSAKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		return kp
	}
	signing, otherSigning, encryption, otherEncryption := pair(), pair(), pair(), pair()
	sign := func(signer *crypto.KeyPair, accountID, signingPEM, encryptionPEM, alg string) string {
		key, err := crypto.AccountSigningKey.ParsePrivate(signer.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		signature, err := crypto.SignData(key, AccountEncryptionKeyCanonical(accountID,
			crypto.AccountKeyFingerprint([]byte(signingPEM)), crypto.AccountKeyFingerprint([]byte(encryptionPEM)), alg))
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(signature)
	}
	good := sign(signing, account, signing.PublicKey, encryption.PublicKey, label)

	key, err := VerifyAccountEncryptionKey(account, signing.PublicKey, encryption.PublicKey, label, good)
	if err != nil {
		t.Fatalf("the right statement is refused: %v", err)
	}
	want, err := crypto.AccountEncryptionKey.ParsePublic(encryption.PublicKey)
	if err != nil || !key.Equal(want) {
		t.Fatalf("returned another key (%v)", err)
	}

	tampered := []byte(good)
	if tampered[10] == 'A' {
		tampered[10] = 'B'
	} else {
		tampered[10] = 'A'
	}
	respelled := strings.ReplaceAll(signing.PublicKey, "\n", "\r\n")
	if respelledKey, err := crypto.AccountSigningKey.ParsePublic(respelled); err != nil {
		t.Fatalf("the respelled PEM does not parse: %v", err)
	} else if signingKey, err := crypto.AccountSigningKey.ParsePublic(signing.PublicKey); err != nil || !respelledKey.Equal(signingKey) {
		t.Fatalf("the respelled PEM is another key (%v)", err)
	}
	cases := map[string]struct{ account, signing, encryption, alg, signature string }{
		"signed by another key": {account, signing.PublicKey, encryption.PublicKey, label,
			sign(otherSigning, account, signing.PublicKey, encryption.PublicKey, label)},
		"signed by the encryption key": {account, signing.PublicKey, encryption.PublicKey, label,
			sign(encryption, account, signing.PublicKey, encryption.PublicKey, label)},
		"names another account": {account, signing.PublicKey, encryption.PublicKey, label,
			sign(signing, otherAccount, signing.PublicKey, encryption.PublicKey, label)},
		"names another signing key": {account, signing.PublicKey, encryption.PublicKey, label,
			sign(signing, account, otherSigning.PublicKey, encryption.PublicKey, label)},
		"names another encryption key": {account, signing.PublicKey, encryption.PublicKey, label,
			sign(signing, account, signing.PublicKey, otherEncryption.PublicKey, label)},
		"names another algorithm": {account, signing.PublicKey, encryption.PublicKey, label,
			sign(signing, account, signing.PublicKey, encryption.PublicKey, "another")},
		"presented with another algorithm": {account, signing.PublicKey, encryption.PublicKey, "another",
			sign(signing, account, signing.PublicKey, encryption.PublicKey, "another")},
		"presented with another signing key": {account, otherSigning.PublicKey, encryption.PublicKey, label, good},
		"presented for another account":      {otherAccount, signing.PublicKey, encryption.PublicKey, label, good},
		"a swapped encryption key":           {account, signing.PublicKey, otherEncryption.PublicKey, label, good},
		"the PEM text changed":               {account, signing.PublicKey, encryption.PublicKey + "\n", label, good},
		"a tampered signature":               {account, signing.PublicKey, encryption.PublicKey, label, string(tampered)},
		"no signature":                       {account, signing.PublicKey, encryption.PublicKey, label, ""},
		"a signature that is not Base64":     {account, signing.PublicKey, encryption.PublicKey, label, "!"},
		"no encryption key":                  {account, signing.PublicKey, "", label, good},
		"the signing key itself": {account, signing.PublicKey, signing.PublicKey, label,
			sign(signing, account, signing.PublicKey, signing.PublicKey, label)},
		"the signing key in another PEM spelling": {account, signing.PublicKey, respelled, label,
			sign(signing, account, signing.PublicKey, respelled, label)},
		"no account": {"", signing.PublicKey, encryption.PublicKey, label, good},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			key, err := VerifyAccountEncryptionKey(c.account, c.signing, c.encryption, c.alg, c.signature)
			if !errors.Is(err, ErrEncryptionKeyNotVouched) || key != nil {
				t.Fatalf("got key %v, err %v; want ErrEncryptionKeyNotVouched and no key", key != nil, err)
			}
		})
	}
}

// An archive key is one key: the encryption key fields belong to an account
// recipient only.
func TestEncryptionKeyFieldsAreRefusedForAnArchiveRecipient(t *testing.T) {
	const pem = "-----BEGIN PUBLIC KEY-----\nx\n-----END PUBLIC KEY-----"
	for name, recipient := range map[string]DEKRewrapRecipient{
		"key":       {PublicKey: pem, OrgArchive: true, EncryptionPublicKey: pem},
		"signature": {PublicKey: pem, OrgArchive: true, EncryptionKeySignature: "c2ln"},
	} {
		if err := validateRewrapRecipients([]DEKRewrapRecipient{recipient}, ""); err == nil {
			t.Errorf("an org archive recipient with an encryption %s is valid", name)
		}
	}
	for name, request := range map[string]ArchiveUnwrapAndRewrapRequest{
		"key":       {WrappedForArchiveB64: "eA==", WrappingAlg: wrapLabel, RecipientPublicKey: pem, RecipientEncryptionPublicKey: pem},
		"signature": {WrappedForArchiveB64: "eA==", WrappingAlg: wrapLabel, RecipientPublicKey: pem, RecipientEncryptionKeySignature: "c2ln"},
	} {
		if err := request.Validate(); err == nil {
			t.Errorf("an archive rewrap without a recipient account but with an encryption %s is valid", name)
		}
	}
}
