// rawkeys.go — the signature keys that travel as raw bytes.

package crypto

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"io"
)

// Ed25519 is Ed25519 with a raw 32-byte public key, a 64-byte private key
// (seed then public key) and a 64-byte signature.
const Ed25519 Algorithm = "ed25519"

// ErrRawKey: a raw key or signature does not have the form its role takes.
var ErrRawKey = errors.New("key or signature has the wrong form for this use")

// ErrRawSignature: the signature does not verify.
var ErrRawSignature = errors.New("signature verification failed")

// RawRole is a use of a signature key that travels as raw bytes. Its
// algorithm is implied by the role or stored in a label next to the key.
type RawRole struct {
	name      string
	algorithm Algorithm
}

var (
	// RequestKey: the per-device key that signs requests.
	RequestKey = RawRole{name: "device request key", algorithm: Ed25519}
	// MLSLeafKey: the per-device MLS leaf signature key.
	MLSLeafKey = RawRole{name: "MLS leaf key", algorithm: Ed25519}
	// ShareProofKey: the key derived from an archive share that proves the
	// share was opened.
	ShareProofKey = RawRole{name: "share proof key", algorithm: Ed25519}
	// RecoveryProofKey: the key derived from a recovery key that proves it in
	// an operator ceremony.
	RecoveryProofKey = RawRole{name: "recovery proof key", algorithm: Ed25519}
)

// Algorithm is the label stored with a key of this role.
func (r RawRole) Algorithm() Algorithm { return r.algorithm }

// Accepts reports whether label is one a key of this role can have.
func (r RawRole) Accepts(label string) bool { return label == string(r.algorithm) }

// PublicKeySize, PrivateKeySize, SeedSize and SignatureSize are the lengths
// in bytes of this role's values.
func (r RawRole) PublicKeySize() int  { return ed25519.PublicKeySize }
func (r RawRole) PrivateKeySize() int { return ed25519.PrivateKeySize }
func (r RawRole) SeedSize() int       { return ed25519.SeedSize }
func (r RawRole) SignatureSize() int  { return ed25519.SignatureSize }

// ValidPublicKey reports whether public has the form of a public key of
// this role.
func (r RawRole) ValidPublicKey(public []byte) bool { return len(public) == r.PublicKeySize() }

// ValidPrivateKey reports whether private has the form of a private key of
// this role.
func (r RawRole) ValidPrivateKey(private []byte) bool { return len(private) == r.PrivateKeySize() }

// ValidSignature reports whether signature has the form of a signature of
// this role. It does not verify it.
func (r RawRole) ValidSignature(signature []byte) bool { return len(signature) == r.SignatureSize() }

// Generate makes a new key pair from random.
func (r RawRole) Generate(random io.Reader) (public, private []byte, err error) {
	pub, priv, err := ed25519.GenerateKey(random)
	if err != nil {
		return nil, nil, err
	}
	return pub, priv, nil
}

// FromSeed derives the private key of a seed of SeedSize bytes. The caller
// wipes the seed and the returned key.
func (r RawRole) FromSeed(seed []byte) ([]byte, error) {
	if len(seed) != r.SeedSize() {
		return nil, ErrRawKey
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// PublicOf returns the public half of private, or nil when private does not
// have the form of a private key.
func (r RawRole) PublicOf(private []byte) []byte {
	if !r.ValidPrivateKey(private) {
		return nil
	}
	return ed25519.PrivateKey(private).Public().(ed25519.PublicKey)
}

// IsPair reports whether public is the public half stored inside private.
func (r RawRole) IsPair(private, public []byte) bool {
	return r.ValidPrivateKey(private) && r.ValidPublicKey(public) &&
		bytes.Equal(private[r.SeedSize():], public)
}

// Sign signs message with private.
func (r RawRole) Sign(private, message []byte) ([]byte, error) {
	if !r.ValidPrivateKey(private) {
		return nil, ErrRawKey
	}
	return ed25519.Sign(ed25519.PrivateKey(private), message), nil
}

// Verify returns nil only when signature is public's signature of message.
func (r RawRole) Verify(public, message, signature []byte) error {
	if !r.ValidPublicKey(public) || !r.ValidSignature(signature) {
		return ErrRawKey
	}
	if !ed25519.Verify(ed25519.PublicKey(public), message, signature) {
		return ErrRawSignature
	}
	return nil
}
