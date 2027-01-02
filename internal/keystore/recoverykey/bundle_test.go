package recoverykey

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/crypto"
)

var bundleTestSigning, bundleTestEncryption = bundleTestKey(), bundleTestKey()

const bundleTestCommitment = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

func bundleTestKey() string {
	pair, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		panic(err)
	}
	return pair.PrivateKey
}

func TestBundleRoundTripIsTheContractJSON(t *testing.T) {
	plaintext, err := BuildBundle([]byte(bundleTestSigning), []byte(bundleTestEncryption), bundleTestCommitment)
	if err != nil {
		t.Fatal(err)
	}
	// The same bytes a JSON encoder writes for the contract's object.
	want, err := json.Marshal(struct {
		V             int    `json:"v"`
		SigningKey    string `json:"signing_key"`
		EncryptionKey string `json:"encryption_key"`
		Commitment    string `json:"personal_dek_commitment"`
	}{3, bundleTestSigning, bundleTestEncryption, bundleTestCommitment})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plaintext, want) {
		t.Fatalf("bundle = %s\nwant     %s", plaintext, want)
	}
	signing, encryption, commitment, err := ParseBundle(plaintext)
	if err != nil || string(signing) != bundleTestSigning || string(encryption) != bundleTestEncryption || commitment != bundleTestCommitment {
		t.Fatalf("parsed %q, %q, %q, %v", signing, encryption, commitment, err)
	}
	// Spacing and field order are JSON's business.
	spaced := strings.Replace(string(plaintext), `{"v":3,`, "{ ", 1)
	spaced = strings.TrimSuffix(spaced, "}") + `, "v": 3 }`
	if _, _, _, err := ParseBundle([]byte(spaced)); err != nil {
		t.Fatalf("another spelling of the same object: %v", err)
	}
}

func TestBuildBundleRefusesWhatIsNotAPrivateKeyPEM(t *testing.T) {
	for name, bad := range map[string]string{
		"empty":        "",
		"no key":       "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n",
		"a public key": "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
		"a quote":      "-----BEGIN PRIVATE KEY-----\nAA\"A\n-----END PRIVATE KEY-----\n",
		"two blocks":   bundleTestSigning + bundleTestEncryption,
	} {
		if out, err := BuildBundle([]byte(bad), []byte(bundleTestEncryption), bundleTestCommitment); !errors.Is(err, ErrBundleMalformed) || out != nil {
			t.Errorf("signing key, %s: %v", name, err)
		}
		if out, err := BuildBundle([]byte(bundleTestSigning), []byte(bad), bundleTestCommitment); !errors.Is(err, ErrBundleMalformed) || out != nil {
			t.Errorf("encryption key, %s: %v", name, err)
		}
	}
}

// Neither account key does the other's job, whatever PEM text a bundle spells
// the two in.
func TestParseBundleRefusesOneKeyInBothPlaces(t *testing.T) {
	header, footer := "-----BEGIN PRIVATE KEY-----\n", "-----END PRIVATE KEY-----\n"
	body := strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(bundleTestSigning, header), footer), "\n", "")
	for name, encryption := range map[string]string{
		"the same text": bundleTestSigning,
		"on one line":   header + body + "\n" + footer,
	} {
		plaintext, err := BuildBundle([]byte(bundleTestSigning), []byte(encryption), bundleTestCommitment)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		signingPEM, encryptionPEM, _, err := ParseBundle(plaintext)
		if !errors.Is(err, ErrBundleMalformed) || signingPEM != nil || encryptionPEM != nil {
			t.Errorf("%s: accepted or returned a key (err %v)", name, err)
		}
	}
}

func TestParseBundleRefusesAPEMThatHoldsNoKey(t *testing.T) {
	const noKey = "-----BEGIN PRIVATE KEY-----\nc2lnbmluZw==\n-----END PRIVATE KEY-----\n"
	for name, keys := range map[string][2]string{
		"signing": {noKey, bundleTestEncryption}, "encryption": {bundleTestSigning, noKey},
	} {
		plaintext, err := BuildBundle([]byte(keys[0]), []byte(keys[1]), bundleTestCommitment)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := ParseBundle(plaintext); !errors.Is(err, ErrBundleMalformed) {
			t.Errorf("%s: %v, want ErrBundleMalformed", name, err)
		}
	}
}

func TestParseBundleRefusesAnythingElse(t *testing.T) {
	good, err := BuildBundle([]byte(bundleTestSigning), []byte(bundleTestEncryption), bundleTestCommitment)
	if err != nil {
		t.Fatal(err)
	}
	text := string(good)
	signingField := text[strings.Index(text, `"signing_key"`) : strings.Index(text, `,"encryption_key"`)+1]
	for name, bad := range map[string]string{
		"empty":                "",
		"a bare PEM":           bundleTestSigning,
		"null":                 "null",
		"an array":             "[3]",
		"version 1":            strings.Replace(text, `"v":3`, `"v":1`, 1),
		"version 4":            strings.Replace(text, `"v":3`, `"v":4`, 1),
		"a string version":     strings.Replace(text, `"v":3`, `"v":"3"`, 1),
		"no version":           strings.Replace(text, `"v":3,`, ``, 1),
		"no signing key":       strings.Replace(text, signingField, ``, 1),
		"an empty signing key": strings.Replace(text, signingField, `"signing_key":"",`, 1),
		"a null signing key":   strings.Replace(text, signingField, `"signing_key":null,`, 1),
		"a numeric key":        strings.Replace(text, signingField, `"signing_key":1,`, 1),
		"a repeated key":       strings.Replace(text, signingField, signingField+signingField, 1),
		"an unknown field":     strings.Replace(text, `"v":3`, `"v":3,"x":1`, 1),
		"another name":         strings.Replace(text, `"encryption_key"`, `"Encryption_key"`, 1),
		"another escape":       strings.Replace(text, `\n`, `\u000a`, 1),
		"a second object":      text + text,
		"trailing text":        text + "x",
	} {
		signing, encryption, _, err := ParseBundle([]byte(bad))
		if !errors.Is(err, ErrBundleMalformed) || signing != nil || encryption != nil {
			t.Errorf("%s: accepted or returned a key (err %v)", name, err)
		}
	}
}
