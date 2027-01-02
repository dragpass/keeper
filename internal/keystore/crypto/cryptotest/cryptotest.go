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
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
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

// ForgedPrivateKeyPEM returns a PKCS#8 "private key" that anybody can write
// who knows only the public key: the modulus and exponent are the account's,
// everything else is made up. With three primes Go's parser and Validate accept
// it and its public half equals the account's; with two they refuse it.
func ForgedPrivateKeyPEM(t testing.TB, publicKeyPEM string, primes int) string {
	t.Helper()
	public, err := ParsePublicKey(publicKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	type additionalPrime struct{ Prime, Exp, Coeff *big.Int }
	key := struct {
		Version              int
		N                    *big.Int
		E                    int
		D, P, Q, Dp, Dq, Inv *big.Int
		Additional           []additionalPrime `asn1:"optional,omitempty"`
	}{
		N: public.N, E: public.E, D: big.NewInt(3),
		P: big.NewInt(3), Q: big.NewInt(5), Dp: big.NewInt(1), Dq: big.NewInt(3), Inv: big.NewInt(2),
	}
	switch primes {
	case 2:
	case 3:
		key.Version = 1
		key.Additional = []additionalPrime{{big.NewInt(7), big.NewInt(3), big.NewInt(1)}}
	default:
		t.Fatalf("%d primes", primes)
	}
	pkcs1, err := asn1.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(struct {
		Version   int
		Algorithm pkix.AlgorithmIdentifier
		Key       []byte
	}{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}, Parameters: asn1.NullRawValue},
		Key:       pkcs1,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}
