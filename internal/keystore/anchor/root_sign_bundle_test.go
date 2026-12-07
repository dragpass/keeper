package anchor

// root_sign_bundle_test.go: cross-repository check of ariadne's offline root
// signing (ariadne cmd/root-sign, lv126) against Keeper's verifier. The
// fixture holds what a real ariadne release build served and exported and
// what cmd/root-sign produced with a test root key. Keeper must accept it with
// that root key in the -ldflags slot, and refuse any changed field or another
// root.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

type rootSignBundleFixture struct {
	RootPublicKeyPEM      string `json:"root_public_key_pem"`
	OtherRootPublicKeyPEM string `json:"other_root_public_key_pem"`
	ServerKeys            struct {
		Keys []struct {
			Version       uint      `json:"version"`
			PublicKeyPEM  string    `json:"public_key_pem"`
			IssuedAt      time.Time `json:"issued_at"`
			ExpiresAt     time.Time `json:"expires_at"`
			Status        string    `json:"status"`
			RootSignature string    `json:"root_signature"`
		} `json:"keys"`
		RootPublicKeyFingerprint string `json:"root_public_key_fingerprint"`
	} `json:"server_keys"`
	SigningRequests []struct {
		Version                  uint   `json:"version"`
		PayloadBase64            string `json:"payload_base64"`
		PayloadSHA256            string `json:"payload_sha256"`
		RootPublicKeyFingerprint string `json:"root_public_key_fingerprint"`
	} `json:"signing_requests"`
	Bundles []struct {
		Version                  uint   `json:"version"`
		PayloadSHA256            string `json:"payload_sha256"`
		RootPublicKeyFingerprint string `json:"root_public_key_fingerprint"`
		RootSignature            string `json:"root_signature"`
	} `json:"bundles"`
}

func loadRootSignBundleFixture(t *testing.T) rootSignBundleFixture {
	t.Helper()
	raw, err := os.ReadFile("../testdata/root-sign-bundle-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var f rootSignBundleFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.ServerKeys.Keys) != 2 || len(f.SigningRequests) != 2 || len(f.Bundles) != 2 {
		t.Fatalf("fixture shape: %d keys, %d requests, %d bundles", len(f.ServerKeys.Keys), len(f.SigningRequests), len(f.Bundles))
	}
	return f
}

// The payload Keeper rebuilds from the served entry is byte for byte the one
// the server exported for signing, the fingerprint forms agree, and the
// tool's signature verifies with the root key in the release (-ldflags) slot.
func TestRootSignToolBundleVerifiesWithEmbeddedRoot(t *testing.T) {
	f := loadRootSignBundleFixture(t)
	withTempRootPublicKey(t, f.RootPublicKeyPEM)

	fp, err := ComputeRootKeyFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if fp != f.ServerKeys.RootPublicKeyFingerprint {
		t.Fatalf("embedded fingerprint %s, served %s", fp, f.ServerKeys.RootPublicKeyFingerprint)
	}

	for _, k := range f.ServerKeys.Keys {
		payload := BuildServerKeyRootSigPayload(k.Version, k.PublicKeyPEM, k.IssuedAt.Unix(), k.ExpiresAt.Unix())
		sum := sha256.Sum256(payload)
		payloadSHA := hex.EncodeToString(sum[:])
		matched := 0
		for _, r := range f.SigningRequests {
			if r.Version != k.Version {
				continue
			}
			matched++
			exported, err := base64.StdEncoding.DecodeString(r.PayloadBase64)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(exported, payload) {
				t.Fatalf("v%d: Keeper payload %q differs from the exported %q", k.Version, payload, exported)
			}
			if r.PayloadSHA256 != payloadSHA || r.RootPublicKeyFingerprint != fp {
				t.Fatalf("v%d: request payload_sha256/fingerprint disagree with Keeper", k.Version)
			}
		}
		for _, b := range f.Bundles {
			if b.Version != k.Version {
				continue
			}
			matched++
			if b.PayloadSHA256 != payloadSHA || b.RootPublicKeyFingerprint != fp || b.RootSignature != k.RootSignature {
				t.Fatalf("v%d: bundle disagrees with the served entry or Keeper's payload", k.Version)
			}
		}
		if matched != 2 {
			t.Fatalf("v%d: want one request and one bundle, got %d", k.Version, matched)
		}

		sig, err := base64.StdEncoding.DecodeString(k.RootSignature)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyServerKeyRootSignature(payload, sig); err != nil {
			t.Fatalf("v%d (%s): tool signature refused: %v", k.Version, k.Status, err)
		}
	}
}

func TestRootSignToolBundleRefusesChangedFieldsAndOtherRoot(t *testing.T) {
	f := loadRootSignBundleFixture(t)
	k := f.ServerKeys.Keys[0]
	sig, err := base64.StdEncoding.DecodeString(k.RootSignature)
	if err != nil {
		t.Fatal(err)
	}
	pemByte := strings.Replace(k.PublicKeyPEM, "MIIB", "MIIC", 1)
	if pemByte == k.PublicKeyPEM {
		t.Fatal("fixture PEM has no MIIB prefix to alter")
	}
	cases := map[string]struct {
		root    string
		payload []byte
	}{
		"expires_at plus one second": {f.RootPublicKeyPEM,
			BuildServerKeyRootSigPayload(k.Version, k.PublicKeyPEM, k.IssuedAt.Unix(), k.ExpiresAt.Unix()+1)},
		"issued_at minus one second": {f.RootPublicKeyPEM,
			BuildServerKeyRootSigPayload(k.Version, k.PublicKeyPEM, k.IssuedAt.Unix()-1, k.ExpiresAt.Unix())},
		"one PEM byte changed": {f.RootPublicKeyPEM,
			BuildServerKeyRootSigPayload(k.Version, pemByte, k.IssuedAt.Unix(), k.ExpiresAt.Unix())},
		"PEM trailing newline dropped": {f.RootPublicKeyPEM,
			BuildServerKeyRootSigPayload(k.Version, strings.TrimSuffix(k.PublicKeyPEM, "\n"), k.IssuedAt.Unix(), k.ExpiresAt.Unix())},
		"other version": {f.RootPublicKeyPEM,
			BuildServerKeyRootSigPayload(k.Version+1, k.PublicKeyPEM, k.IssuedAt.Unix(), k.ExpiresAt.Unix())},
		"other root": {f.OtherRootPublicKeyPEM,
			BuildServerKeyRootSigPayload(k.Version, k.PublicKeyPEM, k.IssuedAt.Unix(), k.ExpiresAt.Unix())},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			withTempRootPublicKey(t, c.root)
			if err := VerifyServerKeyRootSignature(c.payload, sig); err == nil {
				t.Fatal("accepted")
			}
		})
	}

	// Fingerprint is over the PEM text: a CRLF copy of the same root key is
	// a different root to Keeper.
	withTempRootPublicKey(t, strings.ReplaceAll(f.RootPublicKeyPEM, "\n", "\r\n"))
	if fp, _ := ComputeRootKeyFingerprint(); fp == f.ServerKeys.RootPublicKeyFingerprint {
		t.Fatal("a CRLF root PEM produced the served fingerprint")
	}
}
