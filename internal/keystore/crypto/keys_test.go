package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"sync"
	"testing"
)

var (
	testKeysMu sync.Mutex
	testKeys   = map[int]*rsa.PrivateKey{}
)

// testKeyOfSize generates each size once per test binary.
func testKeyOfSize(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	testKeysMu.Lock()
	defer testKeysMu.Unlock()
	if k, ok := testKeys[bits]; ok {
		return k
	}
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate RSA-%d: %v", bits, err)
	}
	testKeys[bits] = k
	return k
}

func publicPEMOfSize(t *testing.T, bits int) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&testKeyOfSize(t, bits).PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// A role accepts a key only with the parameters it lists. Keeper applies
// this itself before it wraps a secret to a key or believes its signature.
func TestRolesAcceptOnlyTheirKeySizes(t *testing.T) {
	cases := []struct {
		name string
		role PEMRole
		want map[int]bool
	}{
		{"account", AccountKey, map[int]bool{1024: false, 2048: true, 3072: false}},
		{"archive session", ArchiveSessionKey, map[int]bool{1024: false, 2048: true, 3072: false}},
		{"archive", ArchiveKey, map[int]bool{1024: false, 2048: true, 3072: true}},
		{"server", ServerKey, map[int]bool{1024: false, 2048: true, 3072: true}},
		{"root", RootKey, map[int]bool{1024: false, 2048: true, 3072: true}},
	}
	for _, c := range cases {
		for bits, accepted := range c.want {
			_, err := c.role.ParsePublic(publicPEMOfSize(t, bits))
			if accepted && err != nil {
				t.Errorf("%s key refuses RSA-%d: %v", c.name, bits, err)
			}
			if !accepted && !errors.Is(err, ErrKeyParameters) {
				t.Errorf("%s key, RSA-%d: got %v, want ErrKeyParameters", c.name, bits, err)
			}
		}
	}
}

// ParsePublicKey, for a use whose recipient may be of more than one role,
// still refuses a key below the size every role requires.
func TestParsePublicKeyRefusesAKeyBelowEveryRolesSize(t *testing.T) {
	if _, err := ParsePublicKey(publicPEMOfSize(t, 1024)); !errors.Is(err, ErrKeyParameters) {
		t.Errorf("RSA-1024: got %v, want ErrKeyParameters", err)
	}
	for _, bits := range []int{2048, 3072} {
		if _, err := ParsePublicKey(publicPEMOfSize(t, bits)); err != nil {
			t.Errorf("RSA-%d: %v", bits, err)
		}
	}
}

func TestRolesRefuseAKeyOfAnotherAlgorithm(t *testing.T) {
	// An Ed25519 key in PKIX form.
	const ed25519PEM = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----\n"
	if _, err := AccountKey.ParsePublic(ed25519PEM); !errors.Is(err, ErrKeyAlgorithm) {
		t.Errorf("got %v, want ErrKeyAlgorithm", err)
	}
}

func TestPublicKeyEqualIsAboutTheKeyNotItsText(t *testing.T) {
	text := publicPEMOfSize(t, 2048)
	a, err := AccountKey.ParsePublic(text)
	if err != nil {
		t.Fatal(err)
	}
	b, err := AccountKey.ParsePublic(text + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if !a.Equal(b) {
		t.Error("the same key under another PEM text is not equal")
	}
	other, err := ParsePublicKey(publicPEMOfSize(t, 3072))
	if err != nil {
		t.Fatal(err)
	}
	if a.Equal(other) {
		t.Error("two different keys are equal")
	}
	var none *PublicKey
	if a.Equal(none) || none.Equal(a) || none.Equal(none) {
		t.Error("a nil key equals something")
	}

	fpA, err := a.SPKIFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	fpText, err := RewrapKeyFingerprint(text)
	if err != nil || fpA != fpText {
		t.Errorf("SPKIFingerprint %q differs from RewrapKeyFingerprint %q (%v)", fpA, fpText, err)
	}
	if a.SealedSize() != 256 {
		t.Errorf("SealedSize = %d", a.SealedSize())
	}
}

func TestWipedPrivateKeyNoLongerSignsOrUnwraps(t *testing.T) {
	kp, err := GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ParsePrivateKey(kp.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public()
	wrapped, err := pub.Wrap([]byte("secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := priv.Unwrap(wrapped, nil); err != nil || string(opened) != "secret" {
		t.Fatalf("unwrap before the wipe: %v", err)
	}

	priv.Wipe()
	priv.Wipe() // a second wipe is harmless

	if _, err := priv.Unwrap(wrapped, nil); err == nil {
		t.Error("a wiped key unwrapped a value")
	}
	if _, err := priv.Sign([]byte("message")); err == nil {
		t.Error("a wiped key signed a message")
	}
	var none *PrivateKey
	none.Wipe()
}
