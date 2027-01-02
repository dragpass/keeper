package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
)

func TestRawRoleSignsAndVerifies(t *testing.T) {
	for _, role := range []RawRole{RequestKey, MLSLeafKey, ShareProofKey, RecoveryProofKey} {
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

// The operator's verifier is the public half of a key made from a seed, so
// the server must get the same key from the same seed (RFC 8032, 7.1, test 1).
func TestRecoveryProofKeyFromSeedMatchesRFC8032(t *testing.T) {
	seed, _ := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	private, err := RecoveryProofKey.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(RecoveryProofKey.PublicOf(private)); got != "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" {
		t.Errorf("public key = %s", got)
	}
	signature, err := RecoveryProofKey.Sign(private, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(signature); got != "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b" {
		t.Errorf("signature = %s", got)
	}
}

func TestRawRoleAcceptsOnlyItsOwnLabel(t *testing.T) {
	for _, role := range []RawRole{RequestKey, MLSLeafKey, ShareProofKey, RecoveryProofKey} {
		if !role.Accepts("ed25519") {
			t.Errorf("%s refuses its own label", role.name)
		}
		for _, label := range []string{"", "x", "Ed25519", string(RSAPSSSHA256), string(RSAOAEPSHA256)} {
			if role.Accepts(label) {
				t.Errorf("%s accepts %q", role.name, label)
			}
		}
	}
}
