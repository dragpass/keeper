package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

func TestRawRoleSignsAndVerifies(t *testing.T) {
	for _, role := range []RawRole{RequestKey, MLSLeafKey, ShareProofKey} {
		if role.Algorithm() != Ed25519 {
			t.Errorf("%s: algorithm = %q", role.name, role.Algorithm())
		}
		pub, priv, err := role.Generate(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if !role.ValidPublicKey(pub) || !role.ValidPrivateKey(priv) || !role.IsPair(priv, pub) {
			t.Fatalf("%s: a generated pair is not valid", role.name)
		}
		if !bytes.Equal(role.PublicOf(priv), pub) {
			t.Errorf("%s: PublicOf differs from the generated public key", role.name)
		}
		message := []byte("a canonical request")
		sig, err := role.Sign(priv, message)
		if err != nil {
			t.Fatal(err)
		}
		if !role.ValidSignature(sig) {
			t.Errorf("%s: signature has the wrong form", role.name)
		}
		// The same bytes the algorithm's own package produces and accepts.
		if !ed25519.Verify(ed25519.PublicKey(pub), message, sig) {
			t.Errorf("%s: signature does not verify with crypto/ed25519", role.name)
		}
		if err := role.Verify(pub, message, sig); err != nil {
			t.Errorf("%s: own signature: %v", role.name, err)
		}
		if err := role.Verify(pub, []byte("another request"), sig); !errors.Is(err, ErrRawSignature) {
			t.Errorf("%s: another message: got %v, want ErrRawSignature", role.name, err)
		}
		if err := role.Verify(pub, message, sig[:63]); !errors.Is(err, ErrRawKey) {
			t.Errorf("%s: a shortened signature: got %v, want ErrRawKey", role.name, err)
		}
		if err := role.Verify(pub[:31], message, sig); !errors.Is(err, ErrRawKey) {
			t.Errorf("%s: a shortened key: got %v, want ErrRawKey", role.name, err)
		}
		otherPub, _, _ := role.Generate(rand.Reader)
		if err := role.Verify(otherPub, message, sig); !errors.Is(err, ErrRawSignature) {
			t.Errorf("%s: another key: got %v, want ErrRawSignature", role.name, err)
		}
		if role.IsPair(priv, otherPub) {
			t.Errorf("%s: another public key is taken for the pair", role.name)
		}
	}
}

func TestRawRoleRefusesMalformedPrivateKeys(t *testing.T) {
	if _, err := RequestKey.Sign(make([]byte, 32), []byte("m")); !errors.Is(err, ErrRawKey) {
		t.Errorf("a 32-byte private key: got %v, want ErrRawKey", err)
	}
	if RequestKey.PublicOf(make([]byte, 10)) != nil {
		t.Error("PublicOf a malformed key is not nil")
	}
	if RequestKey.ValidPublicKey(nil) || RequestKey.ValidPrivateKey(nil) || RequestKey.ValidSignature(nil) {
		t.Error("nil is taken for a valid value")
	}
}

func TestRawRoleFromSeedIsTheAlgorithmsDerivation(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, ShareProofKey.SeedSize())
	priv, err := ShareProofKey.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(priv, ed25519.NewKeyFromSeed(seed)) {
		t.Error("FromSeed differs from ed25519.NewKeyFromSeed")
	}
	if _, err := ShareProofKey.FromSeed(seed[:31]); !errors.Is(err, ErrRawKey) {
		t.Errorf("a short seed: got %v, want ErrRawKey", err)
	}
}
