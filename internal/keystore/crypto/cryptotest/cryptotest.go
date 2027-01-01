// Package cryptotest is test support for code that uses
// internal/keystore/crypto. Tests build and inspect keys with the
// algorithm's own types; production code holds crypto.PublicKey and
// crypto.PrivateKey only. These helpers cross between the two through the
// PEM and DER forms, so they need nothing the crypto package does not
// already export.
//
// It is not imported by production code.
package cryptotest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/crypto"
)

// ParsePrivateKey parses a PKCS#8 private key PEM into the algorithm's own
// type.
func ParsePrivateKey(privateKeyPEM string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(privateKeyPEM))
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an RSA private key")
	}
	return key, nil
}

// ParsePublicKey parses a PKIX public key PEM into the algorithm's own
// type. It applies no role's rule.
func ParsePublicKey(publicKeyPEM string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA public key")
	}
	return key, nil
}

// Private returns key as the crypto package holds it; nil stays nil. It
// panics on a key that does not marshal, which a generated test key always
// does.
func Private(key *rsa.PrivateKey) *crypto.PrivateKey {
	if key == nil {
		return nil
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	out, err := crypto.ParsePrivateKeyDER(der)
	if err != nil {
		panic(err)
	}
	return out
}

// Public returns key as the crypto package holds it; nil stays nil. It
// panics on a key the crypto package refuses (one below the size every role
// requires): a test that needs such a key passes its PEM to the code under
// test instead.
func Public(key *rsa.PublicKey) *crypto.PublicKey {
	if key == nil {
		return nil
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		panic(err)
	}
	out, err := crypto.ParsePublicKey(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	if err != nil {
		panic(err)
	}
	return out
}

// SigningPublic is Public for an account's signing key.
func SigningPublic(key *rsa.PublicKey) *crypto.SigningPublicKey {
	if key == nil {
		return nil
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		panic(err)
	}
	out, err := crypto.AccountSigningKey.ParsePublic(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	if err != nil {
		panic(err)
	}
	return out
}

// WeakPublicKeyPEM returns the PEM of a public key below the size every
// role requires (RSA-1024), for tests of the refusal.
func WeakPublicKeyPEM(t testing.TB) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}
