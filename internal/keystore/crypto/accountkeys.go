// accountkeys.go — an account's two keys.
//
// The signing key is the account's identity; the encryption key is the only
// key a secret is wrapped to. Each has its own type with only its own
// operations, so the compiler refuses a signing key as a wrap target and an
// encryption key as a verifier. No asymmetric algorithm planned to replace
// RSA does both jobs, and code that mixes the two could not follow.

package crypto

import (
	"encoding/pem"
	"errors"
)

// Verifier checks signatures, Signer makes them, Wrapper encrypts to a key
// and Unwrapper opens what was encrypted to it.
type (
	Verifier interface {
		Verify(message, signature []byte) error
	}
	Signer interface {
		Sign(message []byte) ([]byte, error)
	}
	Wrapper interface {
		Wrap(plaintext, label []byte) ([]byte, error)
	}
	Unwrapper interface {
		Unwrap(ciphertext, label []byte) ([]byte, error)
	}
)

// AnyPublicKey is a public key of any type of this package, for uses that do
// neither job (rendering it as PEM).
type AnyPublicKey interface {
	public() *PublicKey
}

func (k *PublicKey) public() *PublicKey           { return k }
func (k *SigningPublicKey) public() *PublicKey    { return &k.key }
func (k *EncryptionPublicKey) public() *PublicKey { return &k.key }

// SigningPublicKey verifies an account's signatures.
type SigningPublicKey struct{ key PublicKey }

// EncryptionPublicKey is an account's wrap target.
type EncryptionPublicKey struct{ key PublicKey }

// SigningPrivateKey makes an account's signatures.
type SigningPrivateKey struct{ key *PrivateKey }

// EncryptionPrivateKey opens what was wrapped to an account.
type EncryptionPrivateKey struct{ key *PrivateKey }

// Equal reports whether both are the same key, whatever PEM text each came
// from. A nil key equals nothing.
func (k *SigningPublicKey) Equal(other *SigningPublicKey) bool {
	return k != nil && other != nil && k.key.Equal(&other.key)
}

// Verify checks signature over message.
func (k *SigningPublicKey) Verify(message, signature []byte) error {
	return k.key.Verify(message, signature)
}

// Equal reports whether both are the same key, whatever PEM text each came
// from. A nil key equals nothing.
func (k *EncryptionPublicKey) Equal(other *EncryptionPublicKey) bool {
	return k != nil && other != nil && k.key.Equal(&other.key)
}

// IsSigningKey reports whether the encryption key is the signing key, whatever
// PEM text each came from.
func (k *EncryptionPublicKey) IsSigningKey(signing *SigningPublicKey) bool {
	return k != nil && signing != nil && k.key.Equal(&signing.key)
}

// SPKIFingerprint is the lowercase hex SHA-256 of the key's DER
// SubjectPublicKeyInfo.
func (k *EncryptionPublicKey) SPKIFingerprint() (string, error) { return k.key.SPKIFingerprint() }

// Algorithm is the label of a wrap to this key. The key decides it: a label
// that came with the key is compared with it and selects nothing.
func (k *EncryptionPublicKey) Algorithm() Algorithm { return RSAOAEPSHA256 }

// Wrap encrypts plaintext to the key. label binds the ciphertext to a
// context; nil is the empty label.
func (k *EncryptionPublicKey) Wrap(plaintext, label []byte) ([]byte, error) {
	return k.key.Wrap(plaintext, label)
}

// Public is the public half.
func (k *SigningPrivateKey) Public() *SigningPublicKey {
	return &SigningPublicKey{key: *k.key.Public()}
}

// Sign signs message.
func (k *SigningPrivateKey) Sign(message []byte) ([]byte, error) { return k.key.Sign(message) }

// Wipe clears the key as PrivateKey.Wipe does.
func (k *SigningPrivateKey) Wipe() {
	if k != nil {
		k.key.Wipe()
	}
}

// Public is the public half.
func (k *EncryptionPrivateKey) Public() *EncryptionPublicKey {
	return &EncryptionPublicKey{key: *k.key.Public()}
}

// Unwrap decrypts a value wrapped to the key under label (nil is the empty
// label).
func (k *EncryptionPrivateKey) Unwrap(ciphertext, label []byte) ([]byte, error) {
	return k.key.Unwrap(ciphertext, label)
}

// Wipe clears the key as PrivateKey.Wipe does.
func (k *EncryptionPrivateKey) Wipe() {
	if k != nil {
		k.key.Wipe()
	}
}

// accountKeyParameters is what both account roles accept: exactly the key
// their only generator (Keeper) produces.
var accountKeyParameters = PEMRole{name: "account key", exactBits: 2048}

type (
	signingRole    struct{ parameters PEMRole }
	encryptionRole struct{ parameters PEMRole }
)

var (
	// AccountSigningKey: an account's signing key, one's own or a peer's.
	AccountSigningKey = signingRole{parameters: accountKeyParameters}
	// AccountEncryptionKey: an account's encryption key, one's own or a
	// peer's.
	AccountEncryptionKey = encryptionRole{parameters: accountKeyParameters}
)

// ParsePublic parses a PEM public key and refuses one the role does not
// accept.
func (r signingRole) ParsePublic(publicKeyPEM string) (*SigningPublicKey, error) {
	key, err := r.parameters.ParsePublic(publicKeyPEM)
	if err != nil {
		return nil, err
	}
	return &SigningPublicKey{key: *key}, nil
}

// ParsePrivate parses a PKCS#8 PEM private key and refuses one the role does
// not accept.
func (r signingRole) ParsePrivate(privateKeyPEM string) (*SigningPrivateKey, error) {
	key, err := r.parameters.parsePrivate(privateKeyPEM)
	if err != nil {
		return nil, err
	}
	return &SigningPrivateKey{key: key}, nil
}

// ParsePublic parses a PEM public key and refuses one the role does not
// accept.
func (r encryptionRole) ParsePublic(publicKeyPEM string) (*EncryptionPublicKey, error) {
	key, err := r.parameters.ParsePublic(publicKeyPEM)
	if err != nil {
		return nil, err
	}
	return &EncryptionPublicKey{key: *key}, nil
}

// ParsePrivate parses a PKCS#8 PEM private key and refuses one the role does
// not accept.
func (r encryptionRole) ParsePrivate(privateKeyPEM string) (*EncryptionPrivateKey, error) {
	key, err := r.parameters.parsePrivate(privateKeyPEM)
	if err != nil {
		return nil, err
	}
	return &EncryptionPrivateKey{key: key}, nil
}

// Algorithm is the label of the keys Keeper generates for this role.
func (r encryptionRole) Algorithm() Algorithm { return RSAOAEPSHA256 }

// Accepts reports whether label is one a key of this role can have.
func (r encryptionRole) Accepts(label string) bool { return label == string(r.Algorithm()) }

// SamePrivateKey reports whether two PKCS#8 PEMs hold one key, whatever text
// spells it. It takes bytes the caller wipes and wipes what it decodes.
func SamePrivateKey(a, b []byte) (bool, error) {
	first, err := parsePrivatePEMBytes(a)
	if err != nil {
		return false, err
	}
	defer first.Wipe()
	second, err := parsePrivatePEMBytes(b)
	if err != nil {
		return false, err
	}
	defer second.Wipe()
	return first.Public().Equal(second.Public()), nil
}

// ParsePrivateBytes is ParsePrivate for a PEM in memory the caller wipes: it
// makes no string of it and wipes what it decodes.
func (r signingRole) ParsePrivateBytes(privateKeyPEM []byte) (*SigningPrivateKey, error) {
	key, err := parsePrivatePEMBytes(privateKeyPEM)
	if key, err = r.parameters.acceptPrivate(key, err); err != nil {
		return nil, err
	}
	return &SigningPrivateKey{key: key}, nil
}

// ParsePrivateBytes is the same for the encryption key.
func (r encryptionRole) ParsePrivateBytes(privateKeyPEM []byte) (*EncryptionPrivateKey, error) {
	key, err := parsePrivatePEMBytes(privateKeyPEM)
	if key, err = r.parameters.acceptPrivate(key, err); err != nil {
		return nil, err
	}
	return &EncryptionPrivateKey{key: key}, nil
}

func parsePrivatePEMBytes(privateKeyPEM []byte) (*PrivateKey, error) {
	block, _ := pem.Decode(privateKeyPEM)
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}
	defer clear(block.Bytes)
	return ParsePrivateKeyDER(block.Bytes)
}

func (r PEMRole) parsePrivate(privateKeyPEM string) (*PrivateKey, error) {
	key, err := ParsePrivateKey(privateKeyPEM)
	return r.acceptPrivate(key, err)
}

func (r PEMRole) acceptPrivate(key *PrivateKey, err error) (*PrivateKey, error) {
	if err != nil {
		return nil, err
	}
	if !r.acceptsBits(key.rsa.N.BitLen()) {
		key.Wipe()
		return nil, ErrKeyParameters
	}
	return key, nil
}
