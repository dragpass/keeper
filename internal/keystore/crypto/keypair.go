package crypto

import (
	stdcrypto "crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// RSAPSSOptions returns the PSS options used for signing and verification.
// SaltLength matches the hash output size (SHA-256 = 32 bytes) per RFC 8017.
//
// Exported so root_pubkey.go in the keystore root package can share the same
// options. Internal callers in this package should also use this helper to
// keep algorithm parameters in one place.
func RSAPSSOptions() *rsa.PSSOptions {
	return &rsa.PSSOptions{
		SaltLength: rsa.PSSSaltLengthEqualsHash,
		Hash:       stdcrypto.SHA256,
	}
}

type KeyPair struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

// GenerateRSAKeyPair generates a new RSA key pair and returns it in PEM format
func GenerateRSAKeyPair() (*KeyPair, error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("failed to generate private key: %v", err)
	}

	// Convert private key to PEM format
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal private key: %v", err)
	}
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: privateKeyDER,
	})

	// Extract public key from the private key
	publickey := &privateKey.PublicKey

	// Convert public key to PEM format
	publickeyDER, err := x509.MarshalPKIXPublicKey(publickey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public key: %v", err)
	}

	publicKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: publickeyDER,
	})

	return &KeyPair{
		PrivateKey: string(privateKeyPEM),
		PublicKey:  string(publicKeyPEM),
	}, nil
}

// ParsePrivateKey parses a PEM encoded PKCS#8 private key. It is for
// Keeper's own keys and keys it reconstructs; it applies no role's rule.
func ParsePrivateKey(privateKeyPEM string) (*PrivateKey, error) {
	block, _ := pem.Decode([]byte(privateKeyPEM))
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}
	return ParsePrivateKeyDER(block.Bytes)
}

var errPrimeCount = errors.New("an RSA private key must have exactly two primes")

// ParsePrivateKeyDER parses a PKCS#8 private key. Whoever presents a key that
// parses holds the private half of its Public(). The caller owns der and
// wipes it.
func ParsePrivateKeyDER(der []byte) (*PrivateKey, error) {
	privateKeyInterface, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %v", err)
	}

	privateKey, ok := privateKeyInterface.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("not an RSA private key")
	}
	// Go checks that the primes belong to the modulus only for two of them.
	// With more, anybody can write a "private key" around a public key they
	// know, and its public half equals the real one. Validate passes it too.
	if len(privateKey.Primes) != 2 {
		return nil, errPrimeCount
	}

	return &PrivateKey{rsa: privateKey}, nil
}

// ParsePublicKey parses a PEM encoded public key that some role accepts: it
// refuses a key below the size every role requires. Where the use is known,
// parse with its role (ArchiveKey.ParsePublic and so on), which may be
// stricter.
func ParsePublicKey(publicKeyPEM string) (*PublicKey, error) {
	return anyRole.ParsePublic(publicKeyPEM)
}

// anyRole accepts what at least one role accepts.
var anyRole = PEMRole{name: "public key"}

// PublicKeyToPEM converts a public key to PEM format
func PublicKeyToPEM(publicKey AnyPublicKey) (string, error) {
	publicKeyDER, err := x509.MarshalPKIXPublicKey(publicKey.public().rsa)
	if err != nil {
		return "", fmt.Errorf("failed to marshal public key: %v", err)
	}

	publicKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: publicKeyDER,
	})

	return string(publicKeyPEM), nil
}

// VerifySignature verifies the signature of the data.
func VerifySignature(publicKey Verifier, data string, signature []byte) error {
	return publicKey.Verify([]byte(data), signature)
}

// SignData signs the given data.
func SignData(privateKey Signer, data string) ([]byte, error) {
	return privateKey.Sign([]byte(data))
}

// DecryptData decrypts the given encrypted data using the provided private key
func DecryptData(privateKey Unwrapper, encryptedData []byte) ([]byte, error) {
	return DecryptDataWithLabel(privateKey, encryptedData, nil)
}

// DecryptDataWithLabel is DecryptData with a wrap label. A nil label is
// the empty label, byte-identical to DecryptData. A grant wrapped under one
// label does not open under another, which is what binds an audit-only Group
// DEK grant to its policy.
func DecryptDataWithLabel(privateKey Unwrapper, encryptedData, label []byte) ([]byte, error) {
	return privateKey.Unwrap(encryptedData, label)
}

// EncryptData encrypts the given plaintext using the provided public key.
// Today that is RSA-OAEP with SHA-256 (MGF1-SHA256, empty label),
// interoperable with Web Crypto API (RSA-OAEP + hash=SHA-256).
//
// Used by Group DEK wrapping: the recipient is an account's encryption key or
// an archive key, and the caller receives the wrapped ciphertext back. The plaintext Group DEK never leaves the Keeper
// process unless it was the caller's own copy to begin with (the caller
// typically already holds it in the session cache).
func EncryptData(publicKey Wrapper, plaintext []byte) ([]byte, error) {
	return EncryptDataWithLabel(publicKey, plaintext, nil)
}

// EncryptDataWithLabel is EncryptData with a wrap label (nil = empty).
func EncryptDataWithLabel(publicKey Wrapper, plaintext, label []byte) ([]byte, error) {
	return publicKey.Wrap(plaintext, label)
}
