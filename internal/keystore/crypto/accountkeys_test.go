package crypto

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
)

// An account key of either use is exactly RSA-2048, public and private.
//
// That one cannot be used for the other's job is a compile error, not a
// runtime check: SigningPublicKey has no Wrap and EncryptionPublicKey no
// Verify, and the assertions below fail to compile or fail the test when a
// method that would allow it is added.
func TestAccountKeyRolesAcceptOnlyRSA2048(t *testing.T) {
	privatePEM := func(bits int) string {
		der, err := x509.MarshalPKCS8PrivateKey(testKeyOfSize(t, bits))
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	parsers := map[string]func(bits int) error{
		"signing public": func(bits int) error {
			_, err := AccountSigningKey.ParsePublic(publicPEMOfSize(t, bits))
			return err
		},
		"encryption public": func(bits int) error {
			_, err := AccountEncryptionKey.ParsePublic(publicPEMOfSize(t, bits))
			return err
		},
		"signing private": func(bits int) error {
			_, err := AccountSigningKey.ParsePrivate(privatePEM(bits))
			return err
		},
		"encryption private": func(bits int) error {
			_, err := AccountEncryptionKey.ParsePrivate(privatePEM(bits))
			return err
		},
	}
	for name, parse := range parsers {
		if err := parse(2048); err != nil {
			t.Errorf("%s refuses RSA-2048: %v", name, err)
		}
		for _, bits := range []int{1024, 3072} {
			if err := parse(bits); !errors.Is(err, ErrKeyParameters) {
				t.Errorf("%s, RSA-%d: got %v, want ErrKeyParameters", name, bits, err)
			}
		}
	}

	const ed25519PEM = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----\n"
	if _, err := AccountSigningKey.ParsePublic(ed25519PEM); !errors.Is(err, ErrKeyAlgorithm) {
		t.Errorf("signing key of another algorithm: %v", err)
	}
	if _, err := AccountEncryptionKey.ParsePublic(ed25519PEM); !errors.Is(err, ErrKeyAlgorithm) {
		t.Errorf("encryption key of another algorithm: %v", err)
	}
}

func TestAnAccountKeyHasOnlyItsOwnOperations(t *testing.T) {
	for name, key := range map[string]any{"public": &SigningPublicKey{}, "private": &SigningPrivateKey{}} {
		if _, ok := key.(Wrapper); ok {
			t.Errorf("a signing %s key wraps", name)
		}
		if _, ok := key.(Unwrapper); ok {
			t.Errorf("a signing %s key unwraps", name)
		}
	}
	for name, key := range map[string]any{"public": &EncryptionPublicKey{}, "private": &EncryptionPrivateKey{}} {
		if _, ok := key.(Verifier); ok {
			t.Errorf("an encryption %s key verifies", name)
		}
		if _, ok := key.(Signer); ok {
			t.Errorf("an encryption %s key signs", name)
		}
	}
}

func TestAccountKeysDoTheirJobUntilWiped(t *testing.T) {
	signing, err := GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	encryption, err := GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := AccountSigningKey.ParsePrivate(signing.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := AccountSigningKey.ParsePublic(signing.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !signer.Public().Equal(verifier) {
		t.Error("the signing key's public half is another key")
	}
	signature, err := SignData(signer, "message")
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySignature(verifier, "message", signature); err != nil {
		t.Errorf("verify: %v", err)
	}

	opener, err := AccountEncryptionKey.ParsePrivate(encryption.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	target, err := AccountEncryptionKey.ParsePublic(encryption.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !opener.Public().Equal(target) {
		t.Error("the encryption key's public half is another key")
	}
	wrapped, err := EncryptDataWithLabel(target, []byte("secret"), []byte("label"))
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := DecryptDataWithLabel(opener, wrapped, []byte("label")); err != nil || string(opened) != "secret" {
		t.Errorf("unwrap: %q, %v", opened, err)
	}

	signer.Wipe()
	opener.Wipe()
	if _, err := signer.Sign([]byte("message")); err == nil {
		t.Error("a wiped signing key signed")
	}
	if _, err := opener.Unwrap(wrapped, []byte("label")); err == nil {
		t.Error("a wiped encryption key unwrapped")
	}
	var noSigner *SigningPrivateKey
	var noOpener *EncryptionPrivateKey
	noSigner.Wipe()
	noOpener.Wipe()
}

func TestOneKeyInBothRolesIsRecognised(t *testing.T) {
	first, err := GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	second, err := GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	respell := func(text string) string { return strings.ReplaceAll(text, "\n", "\r\n") }
	signing, err := AccountSigningKey.ParsePublic(first.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		public, private string
		same            bool
	}{
		"the same PEM":     {first.PublicKey, first.PrivateKey, true},
		"another spelling": {respell(first.PublicKey), respell(first.PrivateKey), true},
		"another key":      {second.PublicKey, second.PrivateKey, false},
	} {
		encryption, err := AccountEncryptionKey.ParsePublic(c.public)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if encryption.IsSigningKey(signing) != c.same {
			t.Errorf("%s: public keys, want same=%t", name, c.same)
		}
		if same, err := SamePrivateKey([]byte(first.PrivateKey), []byte(c.private)); err != nil || same != c.same {
			t.Errorf("%s: private keys same=%t (%v), want %t", name, same, err, c.same)
		}
	}
	var none *EncryptionPublicKey
	if none.IsSigningKey(signing) {
		t.Error("no key is the signing key")
	}
	if _, err := SamePrivateKey([]byte(first.PrivateKey), []byte("no PEM")); err == nil {
		t.Error("a text without a key was compared")
	}
}
