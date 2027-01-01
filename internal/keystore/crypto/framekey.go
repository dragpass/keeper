// framekey.go — the key agreement between Keeper and the isolated display
// frame.
//
// The frame sends a one-use public key; Keeper makes its own one-use key,
// derives a shared secret, and sends its public key back. What is derived
// from the secret (HKDF, then AES-256-GCM) is the caller's.

package crypto

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"io"
)

// ECDHP256 is ECDH on P-256, with public keys as PKIX
// SubjectPublicKeyInfo.
const ECDHP256 Algorithm = "ecdh-p256"

// Bounds on the length in bytes of a frame public key in its PKIX form.
const (
	FramePublicKeyMinSize = 64
	FramePublicKeyMaxSize = 256
)

// ErrFrameKey: the frame's public key is not one Keeper agrees with.
var ErrFrameKey = errors.New("frame public key is not accepted")

// parseFramePublicKey reads spki as a frame public key.
func parseFramePublicKey(spki []byte) (*ecdh.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, ErrFrameKey
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, ErrFrameKey
	}
	out, err := key.ECDH()
	if err != nil {
		return nil, ErrFrameKey
	}
	return out, nil
}

// ValidFramePublicKey reports whether spki is a frame public key Keeper
// agrees with.
func ValidFramePublicKey(spki []byte) bool {
	_, err := parseFramePublicKey(spki)
	return err == nil
}

// AgreeWithFrame makes Keeper's one-use key from random and returns its
// public key in PKIX form and the secret shared with the frame's key. The
// caller wipes shared.
func AgreeWithFrame(random io.Reader, frameSPKI []byte) (keeperSPKI, shared []byte, err error) {
	frameKey, err := parseFramePublicKey(frameSPKI)
	if err != nil {
		return nil, nil, err
	}
	keeperKey, err := ecdh.P256().GenerateKey(random)
	if err != nil {
		return nil, nil, err
	}
	shared, err = keeperKey.ECDH(frameKey)
	if err != nil {
		return nil, nil, err
	}
	keeperSPKI, err = x509.MarshalPKIXPublicKey(keeperKey.PublicKey())
	if err != nil {
		for i := range shared {
			shared[i] = 0
		}
		return nil, nil, err
	}
	return keeperSPKI, shared, nil
}
