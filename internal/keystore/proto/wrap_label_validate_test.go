package proto

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// labelledRequest is one request type that takes a wrap to open, with the
// label at one place replaced.
type labelledRequest struct {
	name  string
	field string
	build func(label string) Validator
	// object is the JSON object the label belongs to, and after is the member
	// it directly follows there.
	after string
}

func labelledRequests() []labelledRequest {
	shares := func(label string) []RewrappedShareInput {
		return []RewrappedShareInput{{WrappedKey: "AA==", Ciphertext: "AA==", WrappingAlg: envelopeLabel}, {WrappedKey: "AA==", Ciphertext: "AA==", WrappingAlg: label}}
	}
	rotation := func(share, grant string) ArchiveRotationRequest {
		return ArchiveRotationRequest{
			Shares: []RotationShare{{Index: 1, WrappingAlg: envelopeLabel}, {Index: 2, WrappingAlg: share}},
			Grants: []RotationGrant{{WrappingAlg: grant}},
		}
	}
	proof := func(wrap, key string) ArchiveShareOpenProofRequest {
		return ArchiveShareOpenProofRequest{WrappedKey: "AA==", Ciphertext: "AA==", WrappingAlg: wrap, ProofKeyAlg: key}
	}
	return []labelledRequest{
		{"group_session_open", "wrapping_alg", func(l string) Validator { return GroupSessionOpenRequest{WrappingAlg: l} }, "encrypted_group_dek"},
		{"dek_rewrap_with_old_key_to_self", "wrapping_alg", func(l string) Validator { return DEKRewrapWithOldKeyToSelfRequest{WrappingAlg: l} }, "encrypted_group_dek"},
		{"dek_rewrap_for_member", "wrapping_alg", func(l string) Validator { return DEKRewrapForMemberRequest{WrappingAlg: l} }, "wrapped_for_me_b64"},
		{"dek_unwrap_and_rewrap_for_many", "wrapping_alg", func(l string) Validator { return DEKUnwrapAndRewrapForManyRequest{WrappingAlg: l} }, "wrapped_for_me_b64"},
		{"archive_unwrap_and_rewrap", "wrapping_alg", func(l string) Validator { return ArchiveUnwrapAndRewrapRequest{WrappingAlg: l} }, "wrapped_for_archive_b64"},
		{"archive_quorum_combine_and_rewrap", "wrapping_alg", func(l string) Validator {
			return ArchiveQuorumCombineAndRewrapRequest{WrappingAlg: l, RewrappedShares: shares(envelopeLabel)}
		}, "wrapped_old_dek_b64"},
		{"archive_quorum_combine_and_rewrap share", "rewrapped_shares[1].wrapping_alg", func(l string) Validator {
			return ArchiveQuorumCombineAndRewrapRequest{WrappingAlg: wrapLabel, RewrappedShares: shares(l)}
		}, "ciphertext"},
		{"group_rewrap_prepare member", "wrapping_alg", func(l string) Validator {
			return GroupRewrapPrepareRequest{Member: DEKRewrapForMemberRequest{WrappingAlg: l}}
		}, "wrapped_for_me_b64"},
		{"group_rewrap_prepare many", "wrapping_alg", func(l string) Validator {
			return GroupRewrapPrepareRequest{Many: &DEKUnwrapAndRewrapForManyRequest{WrappingAlg: l}}
		}, "wrapped_for_me_b64"},
		{"group_rewrap_prepare archive", "wrapping_alg", func(l string) Validator {
			return GroupRewrapPrepareRequest{Archive: &ArchiveUnwrapAndRewrapRequest{WrappingAlg: l}}
		}, "wrapped_for_archive_b64"},
		{"group_rewrap_prepare combine", "wrapping_alg", func(l string) Validator {
			return GroupRewrapPrepareRequest{Combine: &ArchiveQuorumCombineAndRewrapRequest{WrappingAlg: l}}
		}, "wrapped_old_dek_b64"},
		{"group_rewrap_prepare combine share", "rewrapped_shares[1].wrapping_alg", func(l string) Validator {
			return GroupRewrapPrepareRequest{Combine: &ArchiveQuorumCombineAndRewrapRequest{WrappingAlg: wrapLabel, RewrappedShares: shares(l)}}
		}, "ciphertext"},
		{"archive_quorum_rotation_prepare share", "shares[1].wrapping_alg", func(l string) Validator { return ArchiveRotationPrepare{Request: rotation(l, wrapLabel)} }, "ciphertext"},
		{"archive_quorum_rotation_prepare grant", "grants[0].wrapping_alg", func(l string) Validator { return ArchiveRotationPrepare{Request: rotation(envelopeLabel, l)} }, "wrapped_old_group_dek"},
		{"archive_quorum_combine_to_staged share", "shares[1].wrapping_alg", func(l string) Validator { return ArchiveRotationExecute{Request: rotation(l, wrapLabel)} }, "ciphertext"},
		{"archive_quorum_combine_to_staged grant", "grants[0].wrapping_alg", func(l string) Validator { return ArchiveRotationExecute{Request: rotation(envelopeLabel, l)} }, "wrapped_old_group_dek"},
		{"archive_share_rewrap", "wrapping_alg", func(l string) Validator { return ArchiveShareRewrapRequest{WrappingAlg: l} }, "ciphertext"},
		{"archive_share_prepare", "wrapping_alg", func(l string) Validator {
			return ArchiveSharePrepareRequest{Request: ArchiveShareRewrapRequest{WrappingAlg: l}}
		}, "ciphertext"},
		{"archive_share_open_proof", "wrapping_alg", func(l string) Validator { return proof(l, proofKeyLabel) }, "ciphertext"},
		{"archive_share_proof_prepare", "wrapping_alg", func(l string) Validator {
			return ArchiveShareProofPrepareRequest{Request: proof(l, proofKeyLabel)}
		}, "ciphertext"},
	}
}

// An absent, misspelt or foreign label is the first thing every one of these
// requests is refused for; both known labels pass, whichever key is to open
// the wrap.
func TestEveryWrapToOpenNeedsAKnownLabel(t *testing.T) {
	for _, c := range labelledRequests() {
		for _, label := range []string{"", "x", "rsa-pss-sha256", "ed25519"} {
			var refusal *ValidationError
			if err := c.build(label).Validate(); !errors.As(err, &refusal) || refusal.Field != c.field || refusal.Reason != "is not a known wrap label" {
				t.Errorf("%s with label %q: %v", c.name, label, err)
			}
		}
		for _, label := range []string{wrapLabel, envelopeLabel} {
			labelled, ok := c.build(label).(interface{ ValidateWrappingAlg() error })
			if !ok {
				t.Fatalf("%s has no label check of its own", c.name)
			}
			if err := labelled.ValidateWrappingAlg(); err != nil {
				t.Errorf("%s with the known label %q: %v", c.name, label, err)
			}
		}
	}
}

// The label is always written, and directly after the wrap it names.
func TestTheWrapLabelFollowsItsWrapOnTheWire(t *testing.T) {
	for _, c := range labelledRequests() {
		encoded, err := json.Marshal(c.build("label-under-test"))
		if err != nil {
			t.Fatal(err)
		}
		_, rest, found := strings.Cut(string(encoded), `,"wrapping_alg":"label-under-test"`)
		before := strings.TrimSuffix(string(encoded), `,"wrapping_alg":"label-under-test"`+rest)
		if !found || !strings.HasPrefix(before[strings.LastIndex(before, `,"`)+1:], `"`+c.after+`":`) &&
			!strings.HasPrefix(before[strings.LastIndex(before, `{"`)+1:], `"`+c.after+`":`) {
			t.Errorf("%s = %s", c.name, encoded)
		}
	}
	encoded, err := json.Marshal(GroupSessionOpenRequest{})
	if err != nil || string(encoded) != `{"encrypted_group_dek":"","wrapping_alg":""}` {
		t.Errorf("a request without a label encodes as %s (%v)", encoded, err)
	}
}

func TestAShareProofKeyNeedsItsLabel(t *testing.T) {
	for _, label := range []string{"", "x", "rsa-pss-sha256", wrapLabel} {
		request := ArchiveShareOpenProofRequest{WrappingAlg: envelopeLabel, ProofKeyAlg: label}
		for name, validator := range map[string]Validator{
			"archive_share_open_proof": request, "archive_share_proof_prepare": ArchiveShareProofPrepareRequest{Request: request},
		} {
			var refusal *ValidationError
			if err := validator.Validate(); !errors.As(err, &refusal) || refusal.Field != "proof_key_alg" {
				t.Errorf("%s with proof key label %q: %v", name, label, err)
			}
		}
	}
	encoded, err := json.Marshal(ArchiveShareOpenProofRequest{ProofPublicKey: "p", ProofKeyAlg: proofKeyLabel})
	if err != nil || !strings.Contains(string(encoded), `"ciphertext":"","wrapping_alg":"","proof_public_key":"p","proof_key_alg":"ed25519"`) {
		t.Errorf("open proof request = %s (%v)", encoded, err)
	}
}

// The requester proof was labelled by the server, so its label is checked
// with the decision that carries it.
func TestADecisionWithAnUnlabelledRequesterProofIsInvalid(t *testing.T) {
	decision := func(label string) ArchiveShareDecision {
		id := "11111111-1111-4111-8111-111111111111"
		return ArchiveShareDecision{
			Purpose: "recovery", RequesterProof: &ArchiveRequesterProofEnvelope{WrappedKey: "AA==", Ciphertext: "AA==", WrappingAlg: label},
			Challenge: strings.Repeat("A", 43), AccountID: id, DeviceID: id, TokenID: id, SessionIssuedAtNanos: 1, OrgID: id,
			RecoverySessionID: id, QuorumID: id, RequestDigest: strings.Repeat("a", 64), IssuedAt: 100, ExpiresAt: 110, ServerKeyVersion: 1, Signature: "AA==",
		}
	}
	if err := decision(envelopeLabel).Validate(); err != nil {
		t.Fatalf("a labelled proof: %v", err)
	}
	for _, label := range []string{"", "x", "rsa-pss-sha256", "ed25519"} {
		if err := decision(label).Validate(); err == nil {
			t.Errorf("a requester proof labelled %q was accepted", label)
		}
	}
	if ArchiveShareDecisionCanonical(decision(envelopeLabel)) != ArchiveShareDecisionCanonical(decision("x")) {
		t.Error("the label entered the text the server signs")
	}
}

// The texts the server recomputes do not name the label.
func TestTheServersTextsDoNotCoverTheLabel(t *testing.T) {
	id := "11111111-1111-4111-8111-111111111111"
	share := ArchiveShareRewrapRequest{
		AccountID: id, OrgID: id, RecoverySessionID: id, WrappedKey: "AA==", Ciphertext: "AA==", WrappingAlg: envelopeLabel,
		SessionPublicKey: "-----BEGIN PUBLIC KEY-----", RecoveryTarget: &ArchiveRecoveryTarget{RequesterAccountID: id, GroupID: id, DekVersion: 1},
	}
	other := share
	other.WrappingAlg = wrapLabel
	first, err := ArchiveShareRequestDigest(share)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := ArchiveShareRequestDigest(other); err != nil || first != second {
		t.Fatalf("the share request text changed with the label (%v)", err)
	}
	rows := []WrappedShare{{ShareIndex: 1, WrappedKey: "AA==", Ciphertext: "AA==", WrappingAlg: envelopeLabel, ProofPublicKey: "p", ProofKeyAlg: proofKeyLabel}}
	digest := ArchiveSplitSharesDigest(rows)
	rows[0].WrappingAlg, rows[0].ProofKeyAlg = "x", "x"
	if ArchiveSplitSharesDigest(rows) != digest {
		t.Fatal("the split shares text changed with a label")
	}
}

// Every response that returns a wrap carries its label beside it.
func TestResponsesCarryTheWrapLabelOnTheWire(t *testing.T) {
	for name, c := range map[string]struct {
		data any
		want string
	}{
		"group_dek_generate_and_open":       {GroupDEKGenerateAndOpenResponseData{GroupHandle: "h", ExpiresAtMs: 1, EncryptedForMeB64: "w", WrappingAlg: "l"}, `{"group_handle":"h","expires_at_ms":1,"encrypted_for_me_b64":"w","wrapping_alg":"l"}`},
		"dek_rewrap_for_member":             {DEKRewrapForMemberResponseData{EncryptedForOtherB64: "w", WrappingAlg: "l", PinEnforced: true, PinState: "tofu"}, `{"encrypted_for_other_b64":"w","wrapping_alg":"l","pin_enforced":true,"pin_state":"tofu"}`},
		"dek_rewrap_with_old_key_to_self":   {DEKRewrapWithOldKeyResponseData{NewEncryptedGroupDEK: "w", WrappingAlg: "l"}, `{"new_encrypted_group_dek":"w","wrapping_alg":"l"}`},
		"dek_unwrap_and_rewrap_for_many":    {DEKUnwrapAndRewrapForManyResponseData{EncryptedForRecipientsB64: []string{"w"}, WrappingAlgs: []string{"l"}, PinEnforced: true, PinStates: []string{"verified"}}, `{"encrypted_for_recipients_b64":["w"],"wrapping_algs":["l"],"pin_enforced":true,"pin_states":["verified"]}`},
		"archive_unwrap_and_rewrap":         {ArchiveUnwrapAndRewrapResponseData{EncryptedForOtherB64: "w", WrappingAlg: "l"}, `{"encrypted_for_other_b64":"w","wrapping_alg":"l"}`},
		"archive_quorum_combine_and_rewrap": {QuorumRewrapGrant{RecipientFingerprint: "f", EncryptedGroupDEKB64: "w", WrappingAlg: "l"}, `{"recipient_fingerprint":"f","encrypted_group_dek_b64":"w","wrapping_alg":"l"}`},
		"archive_quorum_combine_to_staged":  {RotationGrantOutput{ID: "i", Wrapped: "w", WrappingAlg: "l", Fingerprint: "f"}, `{"grant_id":"i","wrapped_old_group_dek":"w","wrapping_alg":"l","recipient_key_fingerprint":"f"}`},
		"archive_key_split":                 {WrappedShare{ShareIndex: 1, WrappedKey: "k", Ciphertext: "c", WrappingAlg: "l", RecipientFingerprint: "f", ProofPublicKey: "p", ProofKeyAlg: "a"}, `{"share_index":1,"wrapped_key":"k","ciphertext":"c","wrapping_alg":"l","recipient_fingerprint":"f","proof_public_key":"p","proof_key_alg":"a"}`},
		"archive_share_rewrap":              {ArchiveShareRewrapResponseData{WrappedKey: "k", Ciphertext: "c", WrappingAlg: "l"}, `{"wrapped_key":"k","ciphertext":"c","wrapping_alg":"l"}`},
	} {
		encoded, err := json.Marshal(c.data)
		if err != nil {
			t.Fatal(err)
		}
		if string(encoded) != c.want {
			t.Errorf("%s = %s", name, encoded)
		}
	}
}
