package anchor

// root_sign_bundle_test.go: cross-repository check of ariadne's offline root
// signing (cmd/root-sign) against Keeper's verifier. The fixture
// (testdata/root-sign-bundle-set-v2.json, public data only) holds two set
// signing requests built with ariadne rootsig.NewSetRequest, the bundles
// cmd/root-sign produced for them with a throwaway root key (OpenSSL 3,
// RSA-PSS), and each set in the served wire shape. Keeper must rebuild the
// exact payload the tool signed and accept the signature with that root in
// the -ldflags slot, and refuse any changed field or another root.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type rootSignSetKey struct {
	Version       uint   `json:"version"`
	PublicKeyPEM  string `json:"public_key_pem"`
	NotBeforeUnix int64  `json:"not_before_unix"`
	NotAfterUnix  int64  `json:"not_after_unix"`
}

type rootSignBundleFixture struct {
	RootPublicKeyPEM      string `json:"root_public_key_pem"`
	OtherRootPublicKeyPEM string `json:"other_root_public_key_pem"`
	ServerKeys            []struct {
		RootPublicKeyFingerprint string `json:"root_public_key_fingerprint"`
		KeySet                   struct {
			Format        string           `json:"format"`
			Sequence      uint64           `json:"sequence"`
			IssuedAtUnix  int64            `json:"issued_at_unix"`
			ActiveVersion uint             `json:"active_version"`
			Keys          []rootSignSetKey `json:"keys"`
			RootSignature string           `json:"root_signature"`
		} `json:"key_set"`
	} `json:"server_keys"`
	SigningRequests []struct {
		Format                   string `json:"format"`
		Sequence                 uint64 `json:"sequence"`
		PayloadBase64            string `json:"payload_base64"`
		PayloadSHA256            string `json:"payload_sha256"`
		RootPublicKeyFingerprint string `json:"root_public_key_fingerprint"`
	} `json:"signing_requests"`
	Bundles []struct {
		Format                   string `json:"format"`
		Sequence                 uint64 `json:"sequence"`
		PayloadSHA256            string `json:"payload_sha256"`
		RootPublicKeyFingerprint string `json:"root_public_key_fingerprint"`
		RootSignature            string `json:"root_signature"`
	} `json:"bundles"`
}

func loadRootSignBundleFixture(t *testing.T) rootSignBundleFixture {
	t.Helper()
	raw, err := os.ReadFile("../testdata/root-sign-bundle-set-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var f rootSignBundleFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.ServerKeys) != 2 || len(f.SigningRequests) != 2 || len(f.Bundles) != 2 {
		t.Fatalf("fixture shape: %d sets, %d requests, %d bundles", len(f.ServerKeys), len(f.SigningRequests), len(f.Bundles))
	}
	return f
}

func fixtureSetPayload(t *testing.T, keys []rootSignSetKey, sequence uint64, issuedAt int64, active uint) []byte {
	t.Helper()
	set := ServerKeySet{Sequence: sequence, IssuedAt: issuedAt, ActiveVersion: active}
	for _, k := range keys {
		sum := sha256.Sum256([]byte(k.PublicKeyPEM))
		set.Entries = append(set.Entries, ServerKeySetEntry{Version: k.Version, PEMSHA256: hex.EncodeToString(sum[:]), NotBefore: k.NotBeforeUnix, NotAfter: k.NotAfterUnix})
	}
	payload, err := BuildServerKeySetPayload(set)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// The payload Keeper rebuilds from each served set is byte for byte the one
// the request carried for signing, the hashes and fingerprint forms agree,
// and the tool's signature verifies with the root in the -ldflags slot.
func TestRootSignToolBundleVerifiesWithEmbeddedRoot(t *testing.T) {
	f := loadRootSignBundleFixture(t)
	withTempRootPublicKey(t, f.RootPublicKeyPEM)
	fp, err := ComputeRootKeyFingerprint()
	if err != nil {
		t.Fatal(err)
	}

	for i, served := range f.ServerKeys {
		s, r, b := served.KeySet, f.SigningRequests[i], f.Bundles[i]
		if s.Format != ServerKeySetFormat || r.Format != "dragpass-server-key-set-signing-request-v2" || b.Format != "dragpass-server-key-set-root-signature-v2" {
			t.Fatalf("set %d formats: %s, %s, %s", i, s.Format, r.Format, b.Format)
		}
		if r.Sequence != s.Sequence || b.Sequence != s.Sequence {
			t.Fatalf("set %d: sequences disagree", i)
		}
		payload := fixtureSetPayload(t, s.Keys, s.Sequence, s.IssuedAtUnix, s.ActiveVersion)
		exported, err := base64.StdEncoding.DecodeString(r.PayloadBase64)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(exported, payload) {
			t.Fatalf("set %d: Keeper payload %q differs from the exported %q", i, payload, exported)
		}
		sum := sha256.Sum256(payload)
		payloadSHA := hex.EncodeToString(sum[:])
		if r.PayloadSHA256 != payloadSHA || b.PayloadSHA256 != payloadSHA {
			t.Fatalf("set %d: payload_sha256 disagrees with Keeper", i)
		}
		if served.RootPublicKeyFingerprint != fp || r.RootPublicKeyFingerprint != fp || b.RootPublicKeyFingerprint != fp {
			t.Fatalf("set %d: root fingerprints disagree with the embedded root", i)
		}
		if b.RootSignature != s.RootSignature {
			t.Fatalf("set %d: served signature is not the bundle's", i)
		}
		sig, err := base64.StdEncoding.DecodeString(s.RootSignature)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyServerKeyRootSignature(payload, sig); err != nil {
			t.Fatalf("set %d: tool signature refused: %v", i, err)
		}
	}
}

func TestRootSignToolBundleRefusesChangedFieldsAndOtherRoot(t *testing.T) {
	f := loadRootSignBundleFixture(t)
	s := f.ServerKeys[1].KeySet
	sig, err := base64.StdEncoding.DecodeString(s.RootSignature)
	if err != nil {
		t.Fatal(err)
	}
	keys := func(mutate func([]rootSignSetKey)) []rootSignSetKey {
		out := append([]rootSignSetKey(nil), s.Keys...)
		mutate(out)
		return out
	}
	pemByte := strings.Replace(s.Keys[1].PublicKeyPEM, "MIIB", "MIIC", 1)
	if pemByte == s.Keys[1].PublicKeyPEM {
		t.Fatal("fixture PEM has no MIIB prefix to alter")
	}
	cases := map[string]struct {
		root    string
		payload []byte
	}{
		"sequence plus one":          {f.RootPublicKeyPEM, fixtureSetPayload(t, s.Keys, s.Sequence+1, s.IssuedAtUnix, s.ActiveVersion)},
		"issued_at minus one second": {f.RootPublicKeyPEM, fixtureSetPayload(t, s.Keys, s.Sequence, s.IssuedAtUnix-1, s.ActiveVersion)},
		"active version swapped":     {f.RootPublicKeyPEM, fixtureSetPayload(t, s.Keys, s.Sequence, s.IssuedAtUnix, 1)},
		"not_after plus one second":  {f.RootPublicKeyPEM, fixtureSetPayload(t, keys(func(k []rootSignSetKey) { k[0].NotAfterUnix++ }), s.Sequence, s.IssuedAtUnix, s.ActiveVersion)},
		"one PEM byte changed":       {f.RootPublicKeyPEM, fixtureSetPayload(t, keys(func(k []rootSignSetKey) { k[1].PublicKeyPEM = pemByte }), s.Sequence, s.IssuedAtUnix, s.ActiveVersion)},
		"PEM trailing newline dropped": {f.RootPublicKeyPEM, fixtureSetPayload(t, keys(func(k []rootSignSetKey) {
			k[1].PublicKeyPEM = strings.TrimSuffix(k[1].PublicKeyPEM, "\n")
		}), s.Sequence, s.IssuedAtUnix, s.ActiveVersion)},
		"entry dropped": {f.RootPublicKeyPEM, fixtureSetPayload(t, s.Keys[1:], s.Sequence, s.IssuedAtUnix, s.ActiveVersion)},
		"other root":    {f.OtherRootPublicKeyPEM, fixtureSetPayload(t, s.Keys, s.Sequence, s.IssuedAtUnix, s.ActiveVersion)},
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
	if fp, _ := ComputeRootKeyFingerprint(); fp == f.ServerKeys[1].RootPublicKeyFingerprint {
		t.Fatal("a CRLF root PEM produced the served fingerprint")
	}
}
