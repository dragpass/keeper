package keytransparency

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/proto"
)

func TestEncodeAccountKeyRotationStatementMatchesWireFixture(t *testing.T) {
	statement := proto.KeyRotationStatement{
		AccountID:      "00000000-0000-4000-8000-000000000001",
		OldFingerprint: strings.Repeat("a", 64),
		NewFingerprint: strings.Repeat("b", 64),
		RotatedAt:      1700000000,
		Reason:         proto.KeyRotationReasonVoluntary,
		OldPublicKey:   "b2xk",
		NewPublicKey:   "bmV3",
		OldSignature:   "b2xkLXNpZw==",
		NewSignature:   "bmV3LXNpZw==",
	}

	got, err := EncodeAccountKeyRotationStatement(statement)
	if err != nil {
		t.Fatal(err)
	}
	want := "dragpass.kt.statement|1|account_key_rotation|" +
		"MDAwMDAwMDAtMDAwMC00MDAwLTgwMDAtMDAwMDAwMDAwMDAx|" +
		"YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYQ|" +
		"YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYg|" +
		"MTcwMDAwMDAwMA|dm9sdW50YXJ5|YjJ4aw|Ym1WMw|YjJ4a0xYTnBadz09|Ym1WM0xYTnBadz09"
	if string(got) != want {
		t.Fatalf("statement = %q, want %q", got, want)
	}
}

func TestEncodeMLSLeafBindingStatementMatchesWireFixture(t *testing.T) {
	declaration := proto.MLSLeafDeclaration{
		AccountID:               "00000000-0000-4000-8000-000000000001",
		DeviceID:                "00000000-0000-4000-8000-000000000002",
		SignatureKey:            "c2lnLWtleQ==",
		SignatureKeyAlg:         "ed25519",
		SignatureKeyFingerprint: strings.Repeat("a", 64),
		NotBefore:               1700000000,
		NotAfter:                1702592000,
		Reason:                  proto.MLSLeafReasonEnroll,
		Signature:               "c2lnLW1scw==",
	}

	got, err := EncodeMLSLeafBindingStatement(declaration, "pem")
	if err != nil {
		t.Fatal(err)
	}
	want := "dragpass.kt.statement|1|mls_leaf_binding|" +
		"MDAwMDAwMDAtMDAwMC00MDAwLTgwMDAtMDAwMDAwMDAwMDAx|" +
		"MDAwMDAwMDAtMDAwMC00MDAwLTgwMDAtMDAwMDAwMDAwMDAy|" +
		"YzJsbkxXdGxlUT09|" +
		"ZWQyNTUxOQ|" +
		"YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYQ|" +
		"MTcwMDAwMDAwMA|MTcwMjU5MjAwMA|ZW5yb2xs|YzJsbkxXMXNjdz09|cGVt"
	if string(got) != want {
		t.Fatalf("statement = %q, want %q", got, want)
	}
	digest := sha256.Sum256(got)
	if sum := hex.EncodeToString(digest[:]); len(got) != 314 || sum != "e6f78a9b69fb6eeca398e99d0bc9d119ce31a92417577fad414da0895f71ac0c" {
		t.Fatalf("%d bytes with SHA-256 %s", len(got), sum)
	}
	declaration.SignatureKeyAlg = "rsa-pss-sha256"
	if _, err := EncodeMLSLeafBindingStatement(declaration, "pem"); err == nil {
		t.Fatal("a statement with another label was encoded")
	}
}

// The vector ariadne and dragpass test against as well. The last field is the
// Base64url of the raw signature bytes, not of their Base64 text.
func TestEncodeAccountEncryptionKeyStatementMatchesTheSharedVector(t *testing.T) {
	got, err := EncodeAccountEncryptionKeyStatement("11111111-2222-4333-8444-555555555555",
		strings.Repeat("a", 64), strings.Repeat("b", 64), "rsa-oaep-sha256-2048", []byte("pem\n"), []byte{0xfb, 0xff, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	want := "dragpass.kt.statement|1|account_encryption_key|" +
		"MTExMTExMTEtMjIyMi00MzMzLTg0NDQtNTU1NTU1NTU1NTU1|" +
		strings.Repeat("YWFh", 21) + "YQ|" + strings.Repeat("YmJi", 21) + "Yg|" +
		"cnNhLW9hZXAtc2hhMjU2LTIwNDg|cGVtCg|-_8A"
	if string(got) != want {
		t.Fatalf("statement = %q, want %q", got, want)
	}
	digest := sha256.Sum256(got)
	if sum := hex.EncodeToString(digest[:]); len(got) != 309 || sum != "85ed0899336749d3711d1a341267674de5198ee025dee670489ab51b9036c204" {
		t.Fatalf("%d bytes with SHA-256 %s", len(got), sum)
	}
}

func TestEncodeAccountEncryptionKeyStatementRefusesMalformedFields(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for name, fields := range map[string][4]string{
		"an uppercase signing fingerprint":     {strings.ToUpper(a), b, "label", "pem"},
		"a short encryption fingerprint":       {a, b[1:], "label", "pem"},
		"an encryption fingerprint not in hex": {a, strings.Repeat("z", 64), "label", "pem"},
		"no label":                             {a, b, "", "pem"},
		"no signing key":                       {a, b, "label", ""},
	} {
		if _, err := EncodeAccountEncryptionKeyStatement("account", fields[0], fields[1], fields[2], []byte(fields[3]), []byte("signature")); err == nil {
			t.Errorf("%s was encoded", name)
		}
	}
}
