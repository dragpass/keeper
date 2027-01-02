// keys.go — the asymmetric keys that travel as PEM, and the roles that say
// which keys a use accepts.
//
// This package is the one place in Keeper that names an asymmetric
// algorithm. Handlers hold a *PublicKey or a *PrivateKey and never the
// algorithm's own type, so replacing or adding an algorithm is a change
// here and to the label a value carries. A guard test fails when another
// package imports an algorithm package.
//
// A role accepts a key only with an algorithm and parameters it lists.
// Keeper applies the rule itself before it wraps a secret to a key or
// believes a signature made with it: the server relays other people's keys
// and is not trusted to choose them.

package crypto

import (
	stdcrypto "crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
)

// Algorithm is the label stored and sent next to a key, a signature or a
// wrapped value. The values are the ones the server and existing payloads
// use.
type Algorithm string

const (
	// RSAPSSSHA256 is RSA-PSS with SHA-256 and a salt as long as the hash.
	RSAPSSSHA256 Algorithm = "rsa-pss-sha256"
	// RSAOAEPSHA256 is RSA-OAEP with SHA-256. The label carries "2048"
	// because that is the value existing rows hold; the size a role accepts
	// is the role's rule.
	RSAOAEPSHA256 Algorithm = "rsa-oaep-sha256-2048"
	// RSAOAEPSHA256AES256GCM is an AES-256-GCM ciphertext whose key is
	// wrapped with RSA-OAEP and SHA-256 (hybrid.go).
	RSAOAEPSHA256AES256GCM Algorithm = "rsa-oaep-sha256-2048-aes-256-gcm"
)

// KnownWrapLabel reports whether label names a construction a wrap can have.
// A known label can still be another than the one of the key that is to open
// the wrap (ErrWrapAlgorithm).
func KnownWrapLabel(label string) bool {
	return label == string(RSAOAEPSHA256) || label == string(RSAOAEPSHA256AES256GCM)
}

// ErrKeyParameters: the key's algorithm is accepted but its parameters (its
// size) are not accepted for the role.
var ErrKeyParameters = errors.New("public key size is not accepted for this use")

// ErrKeyAlgorithm: the key is of an algorithm no role accepts.
var ErrKeyAlgorithm = errors.New("not an RSA public key")

// ErrSignatureAlgorithm: the label sent with a signature is not the scheme of
// the key that is to verify it.
var ErrSignatureAlgorithm = errors.New("signature algorithm is not the one of the signing key")

// ErrWrapAlgorithm: the label sent with a wrap is a known one, but not the
// construction of a wrap to the key that is to open it.
var ErrWrapAlgorithm = errors.New("wrap algorithm is not the one of the opening key")

// minKeyBits is the smallest RSA modulus any role accepts.
const minKeyBits = 2048

// PublicKey is a public key that verifies signatures and that secrets can
// be wrapped to. Its algorithm is not visible to callers.
type PublicKey struct {
	rsa *rsa.PublicKey
}

// PrivateKey is a private key that signs and unwraps. It holds the parsed
// key; Wipe clears what Go exposes of it.
type PrivateKey struct {
	rsa *rsa.PrivateKey
}

// Equal reports whether both are the same key, whatever PEM text each came
// from. A nil key equals nothing.
func (k *PublicKey) Equal(other *PublicKey) bool {
	return k != nil && other != nil && k.rsa.Equal(other.rsa)
}

// SPKIFingerprint is the lowercase hex SHA-256 of the key's DER
// SubjectPublicKeyInfo.
func (k *PublicKey) SPKIFingerprint() (string, error) {
	der, err := x509.MarshalPKIXPublicKey(k.rsa)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// SealedSize is the length in bytes of a value wrapped to this key.
func (k *PublicKey) SealedSize() int { return k.rsa.Size() }

// Verify checks signature over message.
func (k *PublicKey) Verify(message, signature []byte) error {
	hashed := sha256.Sum256(message)
	if err := rsa.VerifyPSS(k.rsa, stdcrypto.SHA256, hashed[:], signature, RSAPSSOptions()); err != nil {
		return fmt.Errorf("signature verification failed: %v", err)
	}
	return nil
}

// SignatureAlgorithm is the one scheme this key signs with. The key decides
// it: a label next to a signature is compared with it and selects nothing.
func (k *PublicKey) SignatureAlgorithm() Algorithm { return RSAPSSSHA256 }

// VerifyLabeled is Verify for a signature that came with a label. A label
// other than the key's own scheme is ErrSignatureAlgorithm, whether or not
// the signature verifies.
func (k *PublicKey) VerifyLabeled(label string, message, signature []byte) error {
	if label != string(k.SignatureAlgorithm()) {
		return ErrSignatureAlgorithm
	}
	return k.Verify(message, signature)
}

// WrapAlgorithm is the label of a wrap to this key. The key decides it: a
// label that came with a wrap is compared with it and selects nothing.
func (k *PublicKey) WrapAlgorithm() Algorithm { return RSAOAEPSHA256 }

// EnvelopeAlgorithm is the label of a HybridWrap to this key, under the same
// rule.
func (k *PublicKey) EnvelopeAlgorithm() Algorithm { return RSAOAEPSHA256AES256GCM }

// Wrap encrypts plaintext to the key. label binds the ciphertext to a
// context; nil is the empty label.
func (k *PublicKey) Wrap(plaintext, label []byte) ([]byte, error) {
	encrypted, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, k.rsa, plaintext, label)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt data: %v", err)
	}
	return encrypted, nil
}

// Public is the public half.
func (k *PrivateKey) Public() *PublicKey {
	return &PublicKey{rsa: &k.rsa.PublicKey}
}

// Sign signs message.
func (k *PrivateKey) Sign(message []byte) ([]byte, error) {
	hashed := sha256.Sum256(message)
	signature, err := rsa.SignPSS(rand.Reader, k.rsa, stdcrypto.SHA256, hashed[:], RSAPSSOptions())
	if err != nil {
		return nil, fmt.Errorf("failed to sign data: %v", err)
	}
	return signature, nil
}

// WrapAlgorithm is the label of a wrap this key opens.
func (k *PrivateKey) WrapAlgorithm() Algorithm { return k.Public().WrapAlgorithm() }

// EnvelopeAlgorithm is the label of a HybridWrap this key opens.
func (k *PrivateKey) EnvelopeAlgorithm() Algorithm { return k.Public().EnvelopeAlgorithm() }

// Unwrap decrypts a value wrapped to the key under label (nil is the empty
// label). A value wrapped under one label does not open under another.
func (k *PrivateKey) Unwrap(ciphertext, label []byte) ([]byte, error) {
	decrypted, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, k.rsa, ciphertext, label)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt data: %v", err)
	}
	return decrypted, nil
}

// Wipe clears the private integer storage Go exposes and leaves the key
// unusable. The implementation may keep internal precomputations outside
// these fields until garbage collection.
func (k *PrivateKey) Wipe() {
	if k == nil || k.rsa == nil {
		return
	}
	clearInt := func(x *big.Int) {
		if x != nil {
			clear(x.Bits())
		}
	}
	clearInt(k.rsa.D)
	for _, p := range k.rsa.Primes {
		clearInt(p)
	}
	clearInt(k.rsa.Precomputed.Dp)
	clearInt(k.rsa.Precomputed.Dq)
	clearInt(k.rsa.Precomputed.Qinv)
	for _, v := range k.rsa.Precomputed.CRTValues {
		clearInt(v.Exp)
		clearInt(v.Coeff)
		clearInt(v.R)
	}
	*k.rsa = rsa.PrivateKey{}
}

// PEMRole is a use of a key that travels as PEM, with the parameters the
// use accepts.
type PEMRole struct {
	name string
	// exactBits is the only modulus size accepted; 0 means any size of at
	// least minKeyBits.
	exactBits int
	// envelopes: HybridWrap envelopes are made to keys of this role.
	envelopes bool
}

// The roles whose keys are a PublicKey. An account's two keys have roles and
// types of their own (accountkeys.go). "Exactly 2,048" is what the only
// generator of that key (Keeper) produces; the others keep an externally
// generated or a larger key usable.
var (
	// ServerKey: a key that signs challenges, permits and decisions.
	ServerKey = PEMRole{name: "server key"}
	// RootKey: the key that signs the server key set.
	RootKey = PEMRole{name: "root key"}
	// ArchiveKey: an org or account archive key.
	ArchiveKey = PEMRole{name: "archive key", envelopes: true}
	// ArchiveSessionKey: a quorum session key.
	ArchiveSessionKey = PEMRole{name: "archive session key", exactBits: 2048, envelopes: true}
)

// ParsePublic parses a PEM public key and refuses one the role does not
// accept.
func (r PEMRole) ParsePublic(publicKeyPEM string) (*PublicKey, error) {
	key, err := parseRSAPublic(publicKeyPEM)
	if err != nil {
		return nil, err
	}
	if !r.acceptsBits(key.N.BitLen()) {
		return nil, ErrKeyParameters
	}
	return &PublicKey{rsa: key}, nil
}

// SealedSize is the length in bytes of a value wrapped to the key Keeper
// generates for this role. A role that also takes larger keys made elsewhere
// has longer values for those (PublicKey.SealedSize).
func (r PEMRole) SealedSize() int {
	return max(r.exactBits, minKeyBits) / 8
}

// AcceptsEnvelope reports whether label is one an envelope to a key of this
// role can have, for a place that holds the envelope and not the key.
func (r PEMRole) AcceptsEnvelope(label string) bool {
	return r.envelopes && label == string(RSAOAEPSHA256AES256GCM)
}

func (r PEMRole) acceptsBits(bits int) bool {
	return bits >= minKeyBits && (r.exactBits == 0 || bits == r.exactBits)
}

// parseRSAPublic reads the first PEM block as a PKIX public key. It applies
// no role's rule.
func parseRSAPublic(publicKeyPEM string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}
	publicKeyInterface, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %v", err)
	}
	publicKey, ok := publicKeyInterface.(*rsa.PublicKey)
	if !ok {
		return nil, ErrKeyAlgorithm
	}
	return publicKey, nil
}
