package proto

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type operatorProofRequestVector struct {
	Fields            map[string]string `json:"fields"`
	Request           string            `json:"request"`
	VerifierStatement string            `json:"verifier_statement"`
}

func operatorProofRequestVectors(t *testing.T) (map[string]operatorProofRequestVector, string) {
	t.Helper()
	raw, err := os.ReadFile("../testdata/operator-recovery-proof-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		WrappedKeeperB64 string `json:"wrapped_keeper_b64"`
		Derivation       struct {
			Vectors []struct {
				PublicKeyB64 string `json:"public_key_b64"`
			} `json:"vectors"`
		} `json:"derivation"`
		Requests []operatorProofRequestVector `json:"requests"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	byStep := map[string]operatorProofRequestVector{}
	for _, r := range v.Requests {
		byStep[r.Fields["step"]] = r
	}
	if got := OperatorRecoveryWrappedKeyHash(v.WrappedKeeperB64); got != byStep["record"].Fields["wrapped_key_hash"] {
		t.Fatalf("wrapped key hash = %s", got)
	}
	return byStep, v.Derivation.Vectors[0].PublicKeyB64
}

func TestOperatorRecoveryRequestMatchesTheGoldenVectorOfEachStep(t *testing.T) {
	vectors, publicKey := operatorProofRequestVectors(t)
	for _, step := range []string{"record", "start", "complete", "generation_claim", "generation_complete"} {
		v := vectors[step]
		r, err := ParseOperatorRecoveryRequest(v.Request)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		got := map[string]string{
			"challenge_id": r.ChallengeID, "step": r.Step, "deployment_id": r.DeploymentID, "account_id": r.AccountID,
			"derivation_account_id": r.DerivationAccountID, "operator_id": r.OperatorID,
			"replaced_operator_id": r.ReplacedOperatorID, "generation": r.Generation, "ceremony_id": r.CeremonyID,
			"console_origin": r.ConsoleOrigin, "account_key_fingerprint": r.AccountKeyFingerprint,
			"verifier_fingerprint": r.VerifierFingerprint, "wrapped_key_hash": r.WrappedKeyHash,
			"issued": v.Fields["issued"], "expires": v.Fields["expires"],
		}
		for field, want := range v.Fields {
			if got[field] != want {
				t.Errorf("%s %s = %q, want %q", step, field, got[field], want)
			}
		}
		if r.IssuedAt != 1800000000 || r.ExpiresAt != 1800000600 {
			t.Errorf("%s times = %d, %d", step, r.IssuedAt, r.ExpiresAt)
		}
	}
	record := vectors["record"]
	if got := OperatorRecoveryVerifierCanonical(record.Fields["challenge_id"], publicKey); got != record.VerifierStatement {
		t.Errorf("verifier statement = %q", got)
	}
}

// operatorProofFieldIndex is the position of each field after the prefix.
var operatorProofFieldIndex = map[string]int{
	"challenge": 0, "step": 1, "deployment": 2, "account": 3, "derivation": 4, "operator": 5, "replaced": 6,
	"generation": 7, "ceremony": 8, "origin": 9, "account key": 10, "verifier": 11, "wrapped": 12, "issued": 13, "expires": 14,
}

func withOperatorProofField(token, field, value string) string {
	parts := strings.Split(strings.TrimPrefix(token, OperatorRecoveryRequestPrefix), "|")
	parts[operatorProofFieldIndex[field]] = value
	return OperatorRecoveryRequestPrefix + strings.Join(parts, "|")
}

func TestOperatorRecoveryRequestIsParsedStrictly(t *testing.T) {
	vectors, _ := operatorProofRequestVectors(t)
	const other = "99999999-9999-4999-8999-999999999999"
	hash := strings.Repeat("ab", 32)
	cases := []struct{ name, step, field, value string }{
		{"unknown step", "start", "step", "recover"},
		{"empty step", "start", "step", ""},
		{"uppercase challenge", "start", "challenge", "AAAAAAAA-7777-4777-8777-777777777771"},
		{"nil challenge", "start", "challenge", "00000000-0000-0000-0000-000000000000"},
		{"deployment form", "start", "deployment", "x"},
		{"account form", "start", "account", "-"},
		{"derivation form", "start", "derivation", "-"},
		{"operator form", "start", "operator", "-"},
		{"ceremony form", "start", "ceremony", "-"},
		{"record for another account", "record", "derivation", other},
		{"start for another account", "start", "derivation", other},
		{"complete for another account", "complete", "derivation", other},
		{"record with a replaced operator", "record", "replaced", other},
		{"start with a replaced operator", "start", "replaced", other},
		{"complete with a replaced operator", "complete", "replaced", other},
		{"record with a generation", "record", "generation", "1"},
		{"start with a generation", "start", "generation", "1"},
		{"complete with a generation", "complete", "generation", "1"},
		{"claim without a replaced operator", "generation_claim", "replaced", "-"},
		{"claim without a generation", "generation_claim", "generation", "-"},
		{"completion without a replaced operator", "generation_complete", "replaced", "-"},
		{"completion without a generation", "generation_complete", "generation", "-"},
		{"claim that replaces its own operator", "generation_claim", "replaced", "33333333-3333-4333-8333-333333333333"},
		{"claim signed in as the replaced account", "generation_claim", "derivation", "22222222-2222-4222-8222-222222222222"},
		{"generation zero", "generation_claim", "generation", "0"},
		{"generation with a leading zero", "generation_claim", "generation", "01"},
		{"generation with a sign", "generation_claim", "generation", "+1"},
		{"generation too large", "generation_claim", "generation", "4294967296"},
		{"http origin", "start", "origin", "http://operator.example"},
		{"origin with a path", "start", "origin", "https://operator.example/"},
		{"origin in uppercase", "start", "origin", "https://Operator.example"},
		{"origin with credentials", "start", "origin", "https://a@operator.example"},
		{"origin with an escape sequence", "start", "origin", "https://operator.example\x1b[2J"},
		{"origin with a line break", "start", "origin", "https://operator.example\nPurpose"},
		{"origin with port zero", "start", "origin", "https://operator.example:0"},
		{"origin with a port too large", "start", "origin", "https://operator.example:65536"},
		{"origin with an empty label", "start", "origin", "https://operator..example"},
		{"origin without a dot", "start", "origin", "https://localhost"},
		{"origin that is an address", "start", "origin", "https://10.0.0.1"},
		{"account key in uppercase", "start", "account key", strings.ToUpper(hash)},
		{"account key missing", "start", "account key", "-"},
		{"record with a verifier", "record", "verifier", hash},
		{"start without a verifier", "start", "verifier", "-"},
		{"claim without a verifier", "generation_claim", "verifier", "-"},
		{"verifier length", "start", "verifier", hash[:62]},
		{"record without a wrapped key hash", "record", "wrapped", "-"},
		{"wrapped key hash length", "record", "wrapped", hash[:62]},
		{"wrapped key hash in uppercase", "record", "wrapped", strings.ToUpper(hash)},
		{"start with a wrapped key hash", "start", "wrapped", hash},
		{"complete with a wrapped key hash", "complete", "wrapped", hash},
		{"claim with a wrapped key hash", "generation_claim", "wrapped", hash},
		{"completion with a wrapped key hash", "generation_complete", "wrapped", hash},
		{"issued with a leading zero", "start", "issued", "01800000000"},
		{"issued with a space", "start", "issued", " 1800000000"},
		{"issued zero", "start", "issued", "0"},
		{"expires before issued", "start", "expires", "1799999999"},
		{"expires with issued", "start", "expires", "1800000000"},
		{"lifetime over ten minutes", "start", "expires", "1800000601"},
		{"expires not a number", "start", "expires", "soon"},
	}
	for _, c := range cases {
		token := withOperatorProofField(vectors[c.step].Request, c.field, c.value)
		if _, err := ParseOperatorRecoveryRequest(token); err == nil {
			t.Errorf("%s: accepted", c.name)
		} else if !IsValidationError(err) {
			t.Errorf("%s: %v is not a validation error", c.name, err)
		} else if len(c.value) > 4 && strings.Contains(err.Error(), c.value) {
			t.Errorf("%s: the error echoes the value: %v", c.name, err)
		}
	}
	start := vectors["start"].Request
	for name, token := range map[string]string{
		"empty":            "",
		"prefix only":      OperatorRecoveryRequestPrefix,
		"one field more":   start + "|x",
		"trailing bar":     start + "|",
		"one field less":   start[:strings.LastIndexByte(start, '|')],
		"version 2":        strings.Replace(start, "proof|1|", "proof|2|", 1),
		"a handoff prefix": strings.Replace(start, "dragpass.operatorrecoveryproof|", "dragpass.operatorhandoff|", 1),
		"leading space":    " " + start,
		"trailing newline": start + "\n",
	} {
		if _, err := ParseOperatorRecoveryRequest(token); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseOperatorRecoveryRequest(withOperatorProofField(start, "origin", "https://operator.example:8443")); err != nil {
		t.Errorf("an origin with a port: %v", err)
	}
}
