package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"testing"
)

func TestAgreeWithFrameDerivesTheSecretTheFrameDerives(t *testing.T) {
	frameKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	frameSPKI, err := x509.MarshalPKIXPublicKey(frameKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if len(frameSPKI) < FramePublicKeyMinSize || len(frameSPKI) > FramePublicKeyMaxSize {
		t.Fatalf("a P-256 frame key is %d bytes, outside the bounds", len(frameSPKI))
	}
	if !ValidFramePublicKey(frameSPKI) {
		t.Fatal("a P-256 frame key is not valid")
	}

	keeperSPKI, shared, err := AgreeWithFrame(rand.Reader, frameSPKI)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParsePKIXPublicKey(keeperSPKI)
	if err != nil {
		t.Fatal(err)
	}
	keeperPub, err := parsed.(*ecdsa.PublicKey).ECDH()
	if err != nil {
		t.Fatal(err)
	}
	frameShared, err := frameKey.ECDH(keeperPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(shared, frameShared) {
		t.Error("Keeper and the frame derive different secrets")
	}

	// Each agreement uses a new Keeper key.
	keeperSPKI2, shared2, err := AgreeWithFrame(rand.Reader, frameSPKI)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(keeperSPKI, keeperSPKI2) || bytes.Equal(shared, shared2) {
		t.Error("two agreements reused Keeper's key")
	}
}

func TestFrameKeyOfAnotherCurveOrAlgorithmIsRefused(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384SPKI, err := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSPKI, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	for name, spki := range map[string][]byte{"P-384": p384SPKI, "Ed25519": edSPKI, "garbage": []byte("not a key"), "empty": nil} {
		if ValidFramePublicKey(spki) {
			t.Errorf("%s: taken for a frame key", name)
		}
		if _, _, err := AgreeWithFrame(rand.Reader, spki); !errors.Is(err, ErrFrameKey) {
			t.Errorf("%s: got %v, want ErrFrameKey", name, err)
		}
	}
}
