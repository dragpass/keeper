package proto

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// reissueVectorsSHA256 pins the bytes of the file ariadne carries too. A
// change of either copy is a change of the contract.
const reissueVectorsSHA256 = "8b67e9c81ac4505d63a7473360ba8612f68d528238e9deb294157a665b6415ba"

type reissueVector struct {
	Name      string            `json:"name"`
	Fields    map[string]string `json:"fields"`
	Request   string            `json:"request"`
	Statement string            `json:"statement"`
}

type reissueVectorFile struct {
	WrappedKeeperB64    string          `json:"wrapped_keeper_b64"`
	EncryptedDEKB64     string          `json:"encrypted_dek_b64"`
	NewAuthSeedB64      string          `json:"new_auth_seed_b64"`
	NewWrappedKeeperB64 string          `json:"new_wrapped_keeper_b64"`
	NewVersion          uint            `json:"new_version"`
	Requests            []reissueVector `json:"requests"`
}

func readReissueVectors(t *testing.T) reissueVectorFile {
	t.Helper()
	raw, err := os.ReadFile("../testdata/recovery-key-reissue-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != reissueVectorsSHA256 {
		t.Fatalf("the vector file has SHA-256 %x", sum)
	}
	var v reissueVectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Requests) != 3 {
		t.Fatalf("%d requests in the vector file", len(v.Requests))
	}
	return v
}

func TestRecoveryKeyReissueRequestMatchesTheGoldenVectors(t *testing.T) {
	v := readReissueVectors(t)
	passwordHash, err := PasswordWrapHash(v.EncryptedDEKB64)
	if err != nil {
		t.Fatal(err)
	}
	for _, vector := range v.Requests {
		r, err := ParseRecoveryKeyReissueRequest(vector.Request)
		if err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		version := "-"
		if r.RecoveryKeyVersion == 1 {
			version = "1"
		}
		got := map[string]string{
			"challenge_id": r.ChallengeID, "basis": r.Basis, "account_id": r.AccountID,
			"account_key_fingerprint": r.AccountKeyFingerprint, "bundle_key_fingerprint": r.BundleKeyFingerprint,
			"wrapped_key_hash": r.WrappedKeyHash, "recovery_key_version": version, "password_wrap_hash": r.PasswordWrapHash,
			"issued": "1800000000", "expires": "1800000900",
		}
		if len(got) != len(vector.Fields) {
			t.Fatalf("%s has %d fields", vector.Name, len(vector.Fields))
		}
		for field, want := range vector.Fields {
			if got[field] != want {
				t.Errorf("%s: %s = %q, want %q", vector.Name, field, got[field], want)
			}
		}
		if r.IssuedAt != 1800000000 || r.ExpiresAt != 1800000900 {
			t.Errorf("%s: times %d, %d", vector.Name, r.IssuedAt, r.ExpiresAt)
		}
		if got := RecoveryWrappedKeeperHash(v.WrappedKeeperB64); got != r.WrappedKeyHash {
			t.Errorf("%s: wrapped key hash = %s", vector.Name, got)
		}
		if r.Basis == "password" && r.PasswordWrapHash != passwordHash {
			t.Errorf("%s: password wrap hash = %s", vector.Name, passwordHash)
		}
		if current := vector.Name == "recovery_key, current"; r.BundleHoldsTheActiveKeys() != current {
			t.Errorf("%s: holds the active keys = %v", vector.Name, !current)
		}
		if got := RecoveryKeyReissueCanonical(r, v.NewVersion, v.NewAuthSeedB64, v.NewWrappedKeeperB64); got != vector.Statement {
			t.Errorf("%s: statement = %q", vector.Name, got)
		}
	}
}

func withReissueField(token, field, value string) string {
	index := map[string]int{
		"challenge": 0, "basis": 1, "account": 2, "account key": 3, "bundle key": 4, "wrapped": 5, "version": 6,
		"password": 7, "issued": 8, "expires": 9,
	}[field]
	parts := strings.Split(strings.TrimPrefix(token, RecoveryKeyReissueRequestPrefix), "|")
	parts[index] = value
	return RecoveryKeyReissueRequestPrefix + strings.Join(parts, "|")
}

func TestRecoveryKeyReissueRequestIsParsedStrictly(t *testing.T) {
	v := readReissueVectors(t)
	tokens := map[string]string{"recovery_key": v.Requests[0].Request, "password": v.Requests[2].Request}
	hash := strings.Repeat("ab", 32)
	for _, c := range []struct{ name, basis, field, value string }{
		{"unknown basis", "recovery_key", "basis", "device"},
		{"empty basis", "recovery_key", "basis", ""},
		{"basis in uppercase", "password", "basis", "Password"},
		{"uppercase challenge", "password", "challenge", "AAAAAAAA-7777-4777-8777-777777777771"},
		{"nil challenge", "password", "challenge", "00000000-0000-0000-0000-000000000000"},
		{"account form", "recovery_key", "account", "alice"},
		{"account missing", "password", "account", "-"},
		{"account key missing", "recovery_key", "account key", "-"},
		{"account key in uppercase", "password", "account key", strings.ToUpper(hash)},
		{"bundle key missing", "recovery_key", "bundle key", "-"},
		{"bundle key length", "recovery_key", "bundle key", hash[:62]},
		{"bundle key of the other basis", "password", "bundle key", hash},
		{"wrapped missing", "recovery_key", "wrapped", "-"},
		{"wrapped missing for the password", "password", "wrapped", "-"},
		{"wrapped in uppercase", "password", "wrapped", strings.ToUpper(hash)},
		{"version missing", "recovery_key", "version", "-"},
		{"version zero", "recovery_key", "version", "0"},
		{"version with a leading zero", "recovery_key", "version", "01"},
		{"version with a sign", "recovery_key", "version", "+1"},
		{"version too large", "recovery_key", "version", "2147483648"},
		{"version of the other basis", "password", "version", "1"},
		{"password wrap missing", "password", "password", "-"},
		{"password wrap length", "password", "password", hash + "ab"},
		{"password wrap of the other basis", "recovery_key", "password", hash},
		{"issued with a leading zero", "recovery_key", "issued", "01800000000"},
		{"issued zero", "password", "issued", "0"},
		{"expires with issued", "recovery_key", "expires", "1800000000"},
		{"expires before issued", "password", "expires", "1799999999"},
		{"lifetime over fifteen minutes", "recovery_key", "expires", "1800000901"},
		{"expires not a number", "password", "expires", "soon"},
	} {
		_, err := ParseRecoveryKeyReissueRequest(withReissueField(tokens[c.basis], c.field, c.value))
		switch {
		case err == nil:
			t.Errorf("%s: accepted", c.name)
		case !IsValidationError(err):
			t.Errorf("%s: %v is not a validation error", c.name, err)
		case len(c.value) > 8 && strings.Contains(err.Error(), c.value):
			t.Errorf("%s: the error echoes the value: %v", c.name, err)
		}
	}
	token := tokens["recovery_key"]
	for name, text := range map[string]string{
		"empty":            "",
		"prefix only":      RecoveryKeyReissueRequestPrefix,
		"one field more":   token + "|x",
		"trailing bar":     token + "|",
		"one field less":   token[:strings.LastIndexByte(token, '|')],
		"version 2":        strings.Replace(token, "request|1|", "request|2|", 1),
		"the statement":    v.Requests[0].Statement,
		"leading space":    " " + token,
		"trailing newline": token + "\n",
	} {
		if _, err := ParseRecoveryKeyReissueRequest(text); !IsValidationError(err) {
			t.Errorf("%s: %v, want a validation error", name, err)
		}
	}
}

// A field that belongs to the other basis is refused, not ignored.
func TestRecoveryKeyReissueRequestsTakeOnlyTheFieldsOfTheirBasis(t *testing.T) {
	v := readReissueVectors(t)
	withKey := AuthRecoveryReissuePrepareRequest{
		ChallengeToken: v.Requests[0].Request, Signature: "sig", NewRecoveryKey: "new", CurrentRecoveryKey: "current", WrappedKeeperB64: v.WrappedKeeperB64,
	}
	withPassword := AuthRecoveryReissuePrepareRequest{ChallengeToken: v.Requests[2].Request, Signature: "sig", NewRecoveryKey: "new"}
	open := RecoveryReissueConfirmationOpenRequest{ChallengeToken: v.Requests[2].Request, Signature: "sig", EncryptedDEKB64: v.EncryptedDEKB64}
	for name, request := range map[string]interface{ Validate() error }{"recovery key": withKey, "password": withPassword, "open": open} {
		if err := request.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	edit := func(r AuthRecoveryReissuePrepareRequest, change func(*AuthRecoveryReissuePrepareRequest)) AuthRecoveryReissuePrepareRequest {
		change(&r)
		return r
	}
	editOpen := func(change func(*RecoveryReissueConfirmationOpenRequest)) RecoveryReissueConfirmationOpenRequest {
		r := open
		change(&r)
		return r
	}
	for name, request := range map[string]interface{ Validate() error }{
		"no request":                     edit(withKey, func(r *AuthRecoveryReissuePrepareRequest) { r.ChallengeToken = "" }),
		"no signature":                   edit(withKey, func(r *AuthRecoveryReissuePrepareRequest) { r.Signature = "" }),
		"no new key":                     edit(withKey, func(r *AuthRecoveryReissuePrepareRequest) { r.NewRecoveryKey = "" }),
		"no current key":                 edit(withKey, func(r *AuthRecoveryReissuePrepareRequest) { r.CurrentRecoveryKey = "" }),
		"no bundle":                      edit(withKey, func(r *AuthRecoveryReissuePrepareRequest) { r.WrappedKeeperB64 = "" }),
		"password with a current key":    edit(withPassword, func(r *AuthRecoveryReissuePrepareRequest) { r.CurrentRecoveryKey = "current" }),
		"password with a bundle":         edit(withPassword, func(r *AuthRecoveryReissuePrepareRequest) { r.WrappedKeeperB64 = v.WrappedKeeperB64 }),
		"open with the other basis":      editOpen(func(r *RecoveryReissueConfirmationOpenRequest) { r.ChallengeToken = v.Requests[0].Request }),
		"open without a signature":       editOpen(func(r *RecoveryReissueConfirmationOpenRequest) { r.Signature = "" }),
		"open without a wrap":            editOpen(func(r *RecoveryReissueConfirmationOpenRequest) { r.EncryptedDEKB64 = "" }),
		"open with another wrap":         editOpen(func(r *RecoveryReissueConfirmationOpenRequest) { r.EncryptedDEKB64 = "B" + r.EncryptedDEKB64[1:] }),
		"open with a wrap in other text": editOpen(func(r *RecoveryReissueConfirmationOpenRequest) { r.EncryptedDEKB64 += "\n" }),
		"result without an id":           RecoveryReissueConfirmationResultRequest{},
	} {
		if err := request.Validate(); !IsValidationError(err) {
			t.Errorf("%s: %v, want a validation error", name, err)
		}
	}
}
