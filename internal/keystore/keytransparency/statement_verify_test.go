package keytransparency

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	keepercrypto "github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

const monitorAccountID = "00000000-0000-4000-8000-000000000001"

func TestVerifyAccountStatementEnrollment(t *testing.T) {
	pair, err := keepercrypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pem := []byte(pair.PublicKey)
	fingerprint := keepercrypto.AccountKeyFingerprint(pem)
	privateKey, err := cryptotest.ParsePrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	canonical := proto.AccountKeyEnrollmentCanonical(monitorAccountID, fingerprint)
	if canonical != "dragpass.keyenrollment|1|"+monitorAccountID+"|"+fingerprint {
		t.Fatalf("canonical = %q", canonical)
	}
	signature, err := signStatement(t, privateKey, canonical)
	if err != nil {
		t.Fatal(err)
	}
	signatureBytes, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		t.Fatal(err)
	}
	statement, err := EncodeAccountKeyEnrollmentStatement(monitorAccountID, fingerprint, pem, signatureBytes)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyAccountStatement(statement, monitorAccountID)
	if err != nil {
		t.Fatal(err)
	}
	if verified.SourceType != StatementAccountKeyEnrollment || verified.AccountID != monitorAccountID || verified.Fingerprint != fingerprint || verified.Reason != "enroll" || verified.Digest == "" {
		t.Fatalf("unexpected enrollment verdict: %+v", verified)
	}
	if _, err := VerifyAccountStatement(statement, "00000000-0000-4000-8000-000000000002"); err == nil {
		t.Fatal("accepted an enrollment for another account")
	}
	forged, err := EncodeAccountKeyEnrollmentStatement(monitorAccountID, fingerprint, pem, []byte("forged"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAccountStatement(forged, monitorAccountID); err == nil {
		t.Fatal("accepted a forged enrollment signature")
	}
	otherPair, err := keepercrypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keySwapped, err := EncodeAccountKeyEnrollmentStatement(monitorAccountID, fingerprint, []byte(otherPair.PublicKey), signatureBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAccountStatement(keySwapped, monitorAccountID); err == nil {
		t.Fatal("accepted a key that does not match the committed fingerprint")
	}
}

func TestVerifyAccountStatementEncryptionKey(t *testing.T) {
	signing, err := keepercrypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	other, err := keepercrypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	private, err := cryptotest.ParsePrivateKey(signing.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	signingFP := keepercrypto.AccountKeyFingerprint([]byte(signing.PublicKey))
	otherFP := keepercrypto.AccountKeyFingerprint([]byte(other.PublicKey))
	encryptionFP := strings.Repeat("b", 64)
	label := string(keepercrypto.AccountEncryptionKey.Algorithm())
	// sign returns the raw signature of the signing key over the four fields,
	// so that a case that fails does not fail on its signature.
	sign := func(accountID, signingFP, encryptionFP, label string) string {
		encoded, err := signStatement(t, private, proto.AccountEncryptionKeyCanonical(accountID, signingFP, encryptionFP, label))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	// join encodes the fields without the encoder's own checks.
	join := func(fields ...string) []byte {
		parts := []string{statementDomain, "1", StatementAccountEncryptionKey}
		for _, field := range fields {
			parts = append(parts, base64.RawURLEncoding.EncodeToString([]byte(field)))
		}
		return []byte(strings.Join(parts, "|"))
	}

	signature := sign(monitorAccountID, signingFP, encryptionFP, label)
	statement, err := EncodeAccountEncryptionKeyStatement(monitorAccountID, signingFP, encryptionFP, label, []byte(signing.PublicKey), []byte(signature))
	if err != nil {
		t.Fatal(err)
	}
	if joined := join(monitorAccountID, signingFP, encryptionFP, label, signing.PublicKey, signature); string(joined) != string(statement) {
		t.Fatal("the test encodes the fields in another way than the encoder")
	}
	verified, err := VerifyAccountStatement(statement, monitorAccountID)
	if err != nil {
		t.Fatal(err)
	}
	want := VerifiedStatement{
		SourceType: StatementAccountEncryptionKey, AccountID: monitorAccountID, Fingerprint: encryptionFP,
		AccountKeyFingerprint: signingFP, Reason: "enroll", Digest: verified.Digest,
	}
	if verified != want || verified.Digest == "" {
		t.Fatalf("verdict = %+v, want %+v", verified, want)
	}

	const otherAccount = "00000000-0000-4000-8000-000000000002"
	upper := strings.ToUpper(encryptionFP)
	for name, refused := range map[string][]byte{
		"another account":                      join(otherAccount, signingFP, encryptionFP, label, signing.PublicKey, sign(otherAccount, signingFP, encryptionFP, label)),
		"five fields":                          join(monitorAccountID, signingFP, encryptionFP, label, signing.PublicKey),
		"seven fields":                         join(monitorAccountID, signingFP, encryptionFP, label, signing.PublicKey, signature, "x"),
		"an uppercase encryption fingerprint":  join(monitorAccountID, signingFP, upper, label, signing.PublicKey, sign(monitorAccountID, signingFP, upper, label)),
		"a short encryption fingerprint":       join(monitorAccountID, signingFP, encryptionFP[1:], label, signing.PublicKey, sign(monitorAccountID, signingFP, encryptionFP[1:], label)),
		"one key for both uses":                join(monitorAccountID, signingFP, signingFP, label, signing.PublicKey, sign(monitorAccountID, signingFP, signingFP, label)),
		"another label":                        join(monitorAccountID, signingFP, encryptionFP, "rsa-pss-sha256", signing.PublicKey, sign(monitorAccountID, signingFP, encryptionFP, "rsa-pss-sha256")),
		"a fingerprint of another signing key": join(monitorAccountID, otherFP, encryptionFP, label, signing.PublicKey, sign(monitorAccountID, otherFP, encryptionFP, label)),
		"another signing key":                  join(monitorAccountID, otherFP, encryptionFP, label, other.PublicKey, sign(monitorAccountID, otherFP, encryptionFP, label)),
		"a signature over other fields":        join(monitorAccountID, signingFP, encryptionFP, label, signing.PublicKey, sign(monitorAccountID, signingFP, strings.Repeat("c", 64), label)),
		"a signature in Base64 text":           join(monitorAccountID, signingFP, encryptionFP, label, signing.PublicKey, base64.StdEncoding.EncodeToString([]byte(signature))),
		"a padded field":                       []byte(string(statement) + "="),
		"the fields under another kind":        []byte(strings.Replace(string(statement), StatementAccountEncryptionKey, StatementAccountKeyEnrollment, 1)),
		"another version":                      []byte(strings.Replace(string(statement), "|1|", "|2|", 1)),
	} {
		if _, err := VerifyAccountStatement(refused, monitorAccountID); !errors.Is(err, ErrInvalidCheckpoint) {
			t.Errorf("%s: %v, want ErrInvalidCheckpoint", name, err)
		}
	}
}

func TestVerifyAccountStatementRotation(t *testing.T) {
	oldKey, err := keepercrypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := keepercrypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	oldPEM := []byte(oldKey.PublicKey)
	newPEM := []byte(newKey.PublicKey)
	rotation := proto.KeyRotationStatement{
		AccountID: monitorAccountID, OldFingerprint: keepercrypto.AccountKeyFingerprint(oldPEM),
		NewFingerprint: keepercrypto.AccountKeyFingerprint(newPEM), RotatedAt: 1700000000,
		Reason:       proto.KeyRotationReasonVoluntary,
		OldPublicKey: base64.StdEncoding.EncodeToString(oldPEM),
		NewPublicKey: base64.StdEncoding.EncodeToString(newPEM),
	}
	oldPrivate, err := cryptotest.ParsePrivateKey(oldKey.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	newPrivate, err := cryptotest.ParsePrivateKey(newKey.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	rotation.OldSignature, err = signStatement(t, oldPrivate, rotation.Canonical())
	if err != nil {
		t.Fatal(err)
	}
	rotation.NewSignature, err = signStatement(t, newPrivate, rotation.Canonical())
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := EncodeAccountKeyRotationStatement(rotation)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyAccountStatement(canonical, monitorAccountID)
	if err != nil {
		t.Fatal(err)
	}
	if verified.SourceType != StatementAccountKeyRotation || verified.Fingerprint != rotation.NewFingerprint || verified.Reason != rotation.Reason || verified.Digest == "" {
		t.Fatalf("unexpected verified statement: %+v", verified)
	}
	if _, err := VerifyAccountStatement(canonical, "00000000-0000-4000-8000-000000000002"); err == nil {
		t.Fatal("accepted a statement for another account")
	}

	// The same key in another PEM spelling has another fingerprint and is
	// still no rotation, however well signed.
	lines := strings.Split(strings.TrimSpace(oldKey.PublicKey), "\n")
	respelled := []byte(lines[0] + "\n" + strings.Join(lines[1:len(lines)-1], "") + "\n" + lines[len(lines)-1] + "\n")
	same := rotation
	same.NewPublicKey = base64.StdEncoding.EncodeToString(respelled)
	same.NewFingerprint = keepercrypto.AccountKeyFingerprint(respelled)
	if same.NewFingerprint == same.OldFingerprint {
		t.Fatal("the other spelling has the same fingerprint")
	}
	if same.OldSignature, err = signStatement(t, oldPrivate, same.Canonical()); err != nil {
		t.Fatal(err)
	}
	if same.NewSignature, err = signStatement(t, oldPrivate, same.Canonical()); err != nil {
		t.Fatal(err)
	}
	if err := verifyAccountSignature(string(respelled), same.NewSignature, same.Canonical()); err != nil {
		t.Fatalf("the signature under the other spelling: %v", err)
	}
	sameStatement, err := EncodeAccountKeyRotationStatement(same)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAccountStatement(sameStatement, monitorAccountID); !errors.Is(err, ErrInvalidCheckpoint) {
		t.Fatalf("a rotation to the same key: %v, want ErrInvalidCheckpoint", err)
	}

	parts := strings.Split(string(canonical), "|")
	parts[6] = base64.RawURLEncoding.EncodeToString([]byte("01700000000"))
	if _, err := VerifyAccountStatement([]byte(strings.Join(parts, "|")), monitorAccountID); err == nil {
		t.Fatal("accepted a non-canonical timestamp encoding")
	}
}

func TestVerifyAccountStatementMLSLeaf(t *testing.T) {
	accountKey, err := keepercrypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	private, err := cryptotest.ParsePrivateKey(accountKey.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyB64 := base64.StdEncoding.EncodeToString(leafKey)
	fingerprint, err := keepercrypto.MLSLeafSignatureKeyFingerprint(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	declaration := proto.MLSLeafDeclaration{
		AccountID: monitorAccountID, DeviceID: "00000000-0000-4000-8000-000000000002",
		SignatureKey: leafKeyB64, SignatureKeyAlg: "ed25519", SignatureKeyFingerprint: fingerprint,
		NotBefore: 1700000000, NotAfter: 1702592000, Reason: proto.MLSLeafReasonEnroll,
	}
	declaration.Signature, err = signStatement(t, private, declaration.Canonical())
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := EncodeMLSLeafBindingStatement(declaration, accountKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyAccountStatement(canonical, monitorAccountID)
	if err != nil {
		t.Fatal(err)
	}
	if verified.SourceType != StatementMLSLeafBinding || verified.DeviceID != declaration.DeviceID || verified.Fingerprint != fingerprint {
		t.Fatalf("unexpected verified statement: %+v", verified)
	}
	// The nine fields an earlier Keeper wrote, and ten whose label is not a
	// leaf key's, each with a signature that is good for its own declaration.
	parts := strings.Split(string(canonical), "|")
	replaced := func(signed string, label ...string) []byte {
		signature, err := signStatement(t, private, signed)
		if err != nil {
			t.Fatal(err)
		}
		out := append([]string{}, parts[:6]...)
		for _, l := range label {
			out = append(out, base64.RawURLEncoding.EncodeToString([]byte(l)))
		}
		out = append(out, parts[7:]...)
		out[len(out)-2] = base64.RawURLEncoding.EncodeToString([]byte(signature))
		return []byte(strings.Join(out, "|"))
	}
	earlier := "dragpass.mls.leaf|2|" + declaration.AccountID + "|" + declaration.DeviceID + "|" + fingerprint + "|1700000000|1702592000|enroll"
	if _, err := VerifyAccountStatement(replaced(earlier), monitorAccountID); !errors.Is(err, ErrInvalidCheckpoint) {
		t.Fatalf("a nine-field statement: %v", err)
	}
	if _, err := VerifyAccountStatement(replaced(earlier, "ed25519"), monitorAccountID); !errors.Is(err, ErrInvalidCheckpoint) {
		t.Fatalf("ten fields over a signature that does not cover the label: %v", err)
	}
	relabelled := declaration
	relabelled.SignatureKeyAlg = "rsa-pss-sha256"
	if _, err := VerifyAccountStatement(replaced(relabelled.Canonical(), relabelled.SignatureKeyAlg), monitorAccountID); !errors.Is(err, ErrInvalidCheckpoint) {
		t.Fatalf("another label: %v", err)
	}
	if _, err := VerifyAccountStatement(replaced(declaration.Canonical(), "ed25519"), monitorAccountID); err != nil {
		t.Fatalf("the same statement rebuilt with its label: %v", err)
	}
	declaration.Signature = base64.StdEncoding.EncodeToString([]byte("forged"))
	forged, err := EncodeMLSLeafBindingStatement(declaration, accountKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAccountStatement(forged, monitorAccountID); err == nil {
		t.Fatal("accepted a forged MLS leaf declaration")
	}
}

func signStatement(t *testing.T, privateKey *rsa.PrivateKey, canonical string) (string, error) {
	t.Helper()
	signature, err := keepercrypto.SignData(cryptotest.Private(privateKey), canonical)
	return base64.StdEncoding.EncodeToString(signature), err
}

func TestMonitorDeviceRequestKeyBinding(t *testing.T) {
	pair, err := keepercrypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := cryptotest.ParsePrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	const device = "77777777-7777-4777-8777-bbbbbbbbbbbb"
	pub := base64.StdEncoding.EncodeToString(make([]byte, 32))
	payload := "dragpass.request-key-binding|1|" + monitorAccountID + "|" + device + "|ed25519|" + pub
	signature, err := signStatement(t, priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(data string) (VerifiedStatement, error) {
		parts := []string{"dragpass.kt.statement", "1", "device_request_key_binding"}
		for _, field := range [][]byte{[]byte(data), []byte(pair.PublicKey), sig} {
			parts = append(parts, base64.RawURLEncoding.EncodeToString(field))
		}
		return VerifyAccountStatement([]byte(strings.Join(parts, "|")), monitorAccountID)
	}
	got, err := verify(payload)
	if err != nil || got.DeviceID != device || got.AccountID != monitorAccountID || got.DevicePublicKey != pub {
		t.Fatalf("binding rejected: %v", err)
	}
	if _, err := verify(strings.Replace(payload, device, monitorAccountID, 1)); err == nil {
		t.Fatal("substituted device accepted")
	}
}
