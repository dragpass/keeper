package recoverykey

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const (
	bundleTestSigning    = "-----BEGIN PRIVATE KEY-----\nc2lnbmlu/+==\nAAAA\n-----END PRIVATE KEY-----\n"
	bundleTestEncryption = "-----BEGIN PRIVATE KEY-----\nZW5jcnlwdA==\n-----END PRIVATE KEY-----\n"
)

func TestBundleRoundTripIsTheContractJSON(t *testing.T) {
	plaintext, err := BuildBundle([]byte(bundleTestSigning), []byte(bundleTestEncryption))
	if err != nil {
		t.Fatal(err)
	}
	// The same bytes a JSON encoder writes for the contract's object.
	want, err := json.Marshal(struct {
		V             int    `json:"v"`
		SigningKey    string `json:"signing_key"`
		EncryptionKey string `json:"encryption_key"`
	}{2, bundleTestSigning, bundleTestEncryption})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plaintext, want) {
		t.Fatalf("bundle = %s\nwant     %s", plaintext, want)
	}
	signing, encryption, err := ParseBundle(plaintext)
	if err != nil || string(signing) != bundleTestSigning || string(encryption) != bundleTestEncryption {
		t.Fatalf("parsed %q, %q, %v", signing, encryption, err)
	}
	// Spacing and field order are JSON's business.
	spaced := strings.Replace(string(plaintext), `{"v":2,`, "{ ", 1)
	spaced = strings.TrimSuffix(spaced, "}") + `, "v": 2 }`
	if _, _, err := ParseBundle([]byte(spaced)); err != nil {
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
		if out, err := BuildBundle([]byte(bad), []byte(bundleTestEncryption)); !errors.Is(err, ErrBundleMalformed) || out != nil {
			t.Errorf("signing key, %s: %v", name, err)
		}
		if out, err := BuildBundle([]byte(bundleTestSigning), []byte(bad)); !errors.Is(err, ErrBundleMalformed) || out != nil {
			t.Errorf("encryption key, %s: %v", name, err)
		}
	}
}

func TestParseBundleRefusesAnythingElse(t *testing.T) {
	good, err := BuildBundle([]byte(bundleTestSigning), []byte(bundleTestEncryption))
	if err != nil {
		t.Fatal(err)
	}
	text := string(good)
	signingField := text[strings.Index(text, `"signing_key"`) : strings.Index(text, `,"encryption_key"`)+1]
	for name, bad := range map[string]string{
		"empty":                "",
		"a bare PEM":           bundleTestSigning,
		"null":                 "null",
		"an array":             "[2]",
		"version 1":            strings.Replace(text, `"v":2`, `"v":1`, 1),
		"version 3":            strings.Replace(text, `"v":2`, `"v":3`, 1),
		"a string version":     strings.Replace(text, `"v":2`, `"v":"2"`, 1),
		"no version":           strings.Replace(text, `"v":2,`, ``, 1),
		"no signing key":       strings.Replace(text, signingField, ``, 1),
		"an empty signing key": strings.Replace(text, signingField, `"signing_key":"",`, 1),
		"a null signing key":   strings.Replace(text, signingField, `"signing_key":null,`, 1),
		"a numeric key":        strings.Replace(text, signingField, `"signing_key":1,`, 1),
		"a repeated key":       strings.Replace(text, signingField, signingField+signingField, 1),
		"an unknown field":     strings.Replace(text, `"v":2`, `"v":2,"x":1`, 1),
		"another name":         strings.Replace(text, `"encryption_key"`, `"Encryption_key"`, 1),
		"another escape":       strings.Replace(text, `\n`, `\u000a`, 1),
		"a second object":      text + text,
		"trailing text":        text + "x",
	} {
		signing, encryption, err := ParseBundle([]byte(bad))
		if !errors.Is(err, ErrBundleMalformed) || signing != nil || encryption != nil {
			t.Errorf("%s: accepted or returned a key (err %v)", name, err)
		}
	}
}
