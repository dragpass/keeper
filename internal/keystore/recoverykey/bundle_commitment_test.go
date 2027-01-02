package recoverykey

import (
	"errors"
	"strings"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
)

func TestBundleTakesOnlyACommitmentInItsOneForm(t *testing.T) {
	good, err := BuildBundle([]byte(bundleTestSigning), []byte(bundleTestEncryption), bundleTestCommitment)
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"none": "", "short": bundleTestCommitment[1:], "long": bundleTestCommitment + "0",
		"upper case": strings.ToUpper(bundleTestCommitment), "not hex": strings.Repeat("g", 64),
	} {
		if out, err := BuildBundle([]byte(bundleTestSigning), []byte(bundleTestEncryption), bad); !errors.Is(err, ErrBundleMalformed) || out != nil {
			t.Errorf("build, %s: %v", name, err)
		}
		text := strings.Replace(string(good), bundleTestCommitment, bad, 1)
		if signing, encryption, commitment, err := ParseBundle([]byte(text)); !errors.Is(err, ErrBundleMalformed) || signing != nil || encryption != nil || commitment != "" {
			t.Errorf("parse, %s: %v", name, err)
		}
	}
	// The form before the commitment: its account is recreated.
	field := `,"personal_dek_commitment":"` + bundleTestCommitment + `"`
	for name, text := range map[string]string{
		"version 2":              strings.Replace(strings.Replace(string(good), field, "", 1), `"v":3`, `"v":2`, 1),
		"version 3 without it":   strings.Replace(string(good), field, "", 1),
		"version 2 with a value": strings.Replace(string(good), `"v":3`, `"v":2`, 1),
	} {
		if _, _, _, err := ParseBundle([]byte(text)); !errors.Is(err, ErrBundleMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestBundleRefusesAKeyMadeFromAPublicKey(t *testing.T) {
	pair, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	forged := cryptotest.ForgedPrivateKeyPEM(t, pair.PublicKey, 3)
	for name, keys := range map[string][2]string{"signing": {forged, bundleTestEncryption}, "encryption": {bundleTestSigning, forged}} {
		plaintext, err := BuildBundle([]byte(keys[0]), []byte(keys[1]), bundleTestCommitment)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := ParseBundle(plaintext); !errors.Is(err, ErrBundleMalformed) {
			t.Errorf("%s: %v, want ErrBundleMalformed", name, err)
		}
	}
}
