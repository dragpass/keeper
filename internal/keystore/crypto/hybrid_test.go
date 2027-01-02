package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func TestHybridWrapUnwrap_RoundTrip(t *testing.T) {
	kp, err := GenerateRSAKeyPair()
	if err != nil {
		t.Fatalf("GenerateRSAKeyPair: %v", err)
	}
	pub, err := ParsePublicKey(kp.PublicKey)
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	priv, err := ParsePrivateKey(kp.PrivateKey)
	if err != nil {
		t.Fatalf("ParsePrivateKey: %v", err)
	}

	// Payload larger than the RSA-OAEP-2048 limit (190 bytes) — the whole point
	// of hybrid wrapping. A Shamir share of a PEM is ~1.7 KB.
	payload := bytes.Repeat([]byte{0xAB}, 2000)

	wrappedKey, ciphertext, err := HybridWrap(pub, payload)
	if err != nil {
		t.Fatalf("HybridWrap: %v", err)
	}
	got, err := HybridUnwrap(priv, string(RSAOAEPSHA256AES256GCM), wrappedKey, ciphertext)
	if err != nil {
		t.Fatalf("HybridUnwrap: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("roundtrip mismatch")
	}
}

func TestHybridUnwrap_WrongKeyFails(t *testing.T) {
	kp1, _ := GenerateRSAKeyPair()
	kp2, _ := GenerateRSAKeyPair()
	pub1, _ := ParsePublicKey(kp1.PublicKey)
	priv2, _ := ParsePrivateKey(kp2.PrivateKey)

	wrappedKey, ciphertext, err := HybridWrap(pub1, []byte("secret-share-bytes"))
	if err != nil {
		t.Fatalf("HybridWrap: %v", err)
	}
	if _, err := HybridUnwrap(priv2, string(RSAOAEPSHA256AES256GCM), wrappedKey, ciphertext); err == nil {
		t.Fatalf("expected unwrap with wrong key to fail")
	}
}

// Only the key's own envelope label opens the envelope, whatever it holds.
func TestHybridUnwrap_RefusesAnotherLabel(t *testing.T) {
	kp, err := GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := ParsePublicKey(kp.PublicKey)
	priv, _ := ParsePrivateKey(kp.PrivateKey)
	wrappedKey, ciphertext, err := HybridWrap(pub, []byte("share"))
	if err != nil {
		t.Fatal(err)
	}
	if pub.EnvelopeAlgorithm() != RSAOAEPSHA256AES256GCM || priv.EnvelopeAlgorithm() != pub.EnvelopeAlgorithm() {
		t.Fatalf("envelope labels: public %q, private %q", pub.EnvelopeAlgorithm(), priv.EnvelopeAlgorithm())
	}
	if opened, err := HybridUnwrap(priv, string(pub.EnvelopeAlgorithm()), wrappedKey, ciphertext); err != nil || string(opened) != "share" {
		t.Fatalf("own label: %q, %v", opened, err)
	}
	for _, label := range []string{"", "x", string(RSAOAEPSHA256), string(RSAPSSSHA256), string(Ed25519), "RSA-OAEP-SHA256-2048-AES-256-GCM"} {
		if opened, err := HybridUnwrap(priv, label, wrappedKey, ciphertext); !errors.Is(err, ErrWrapAlgorithm) || opened != nil {
			t.Errorf("label %q: got %v, want ErrWrapAlgorithm", label, err)
		}
	}
}
