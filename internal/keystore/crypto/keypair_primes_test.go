package crypto_test

import (
	"encoding/pem"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
)

// Code that compares only public halves relies on this: a private key that
// parses is held by somebody who has the private half. Go guarantees it for
// two primes and not for more, and Validate does not tell the difference.
func TestAPrivateKeyMadeFromAPublicKeyIsRefused(t *testing.T) {
	pair, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	// The premise. If a later Go refuses this key itself, the check in
	// ParsePrivateKeyDER is no longer what stops it.
	forged := cryptotest.ForgedPrivateKeyPEM(t, pair.PublicKey, 3)
	public, err := cryptotest.ParsePublicKey(pair.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if key, err := cryptotest.ParsePrivateKey(forged); err != nil || !key.PublicKey.Equal(public) || key.Validate() != nil {
		t.Fatalf("Go no longer accepts the forged key: %v", err)
	}

	for name, primes := range map[string]int{"two primes": 2, "three primes": 3} {
		text := cryptotest.ForgedPrivateKeyPEM(t, pair.PublicKey, primes)
		block, _ := pem.Decode([]byte(text))
		for parser, parse := range map[string]func() error{
			"ParsePrivateKey":           func() error { _, err := crypto.ParsePrivateKey(text); return err },
			"ParsePrivateKeyDER":        func() error { _, err := crypto.ParsePrivateKeyDER(block.Bytes); return err },
			"signing key":               func() error { _, err := crypto.AccountSigningKey.ParsePrivate(text); return err },
			"encryption key":            func() error { _, err := crypto.AccountEncryptionKey.ParsePrivate(text); return err },
			"signing key from bytes":    func() error { _, err := crypto.AccountSigningKey.ParsePrivateBytes([]byte(text)); return err },
			"encryption key from bytes": func() error { _, err := crypto.AccountEncryptionKey.ParsePrivateBytes([]byte(text)); return err },
			"SamePrivateKey, first":     func() error { _, err := crypto.SamePrivateKey([]byte(text), []byte(pair.PrivateKey)); return err },
			"SamePrivateKey, second":    func() error { _, err := crypto.SamePrivateKey([]byte(pair.PrivateKey), []byte(text)); return err },
		} {
			if parse() == nil {
				t.Errorf("%s, %s: a key made from the public key was accepted", parser, name)
			}
		}
	}
	if _, err := crypto.AccountSigningKey.ParsePrivateBytes([]byte(pair.PrivateKey)); err != nil {
		t.Errorf("the real key: %v", err)
	}
}

func TestParsePrivateBytesAppliesTheRoleAndWipesNothingOfTheCaller(t *testing.T) {
	pair, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	given := []byte(pair.PrivateKey)
	key, err := crypto.AccountEncryptionKey.ParsePrivateBytes(given)
	if err != nil || string(given) != pair.PrivateKey {
		t.Fatalf("parse: %v", err)
	}
	public, err := crypto.AccountEncryptionKey.ParsePublic(pair.PublicKey)
	if err != nil || !key.Public().Equal(public) {
		t.Fatalf("another key was parsed (%v)", err)
	}
	if _, err := crypto.AccountSigningKey.ParsePrivateBytes([]byte("no PEM")); err == nil {
		t.Fatal("no PEM was accepted")
	}
}
