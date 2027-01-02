package proto

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
)

const (
	evidenceOwner = "11111111-1111-4111-8111-111111111111"
	evidencePeer  = "22222222-2222-4222-8222-222222222222"
	evidencePEM   = "-----BEGIN PUBLIC KEY-----\nx\n-----END PUBLIC KEY-----"
)

func testEvidence() *KeyTransparencyEvidence {
	return &KeyTransparencyEvidence{StatementB64: "c3RhdGVtZW50", InclusionProofB64: []string{}, ConsistencyProofB64: []string{}}
}

// Each request that names an account takes the log proof of its encryption
// key, holds it to the limits of the other proofs, and refuses it where there
// is no encryption key for it to be about.
func TestEncryptionKeyEvidenceValidation(t *testing.T) {
	member := DEKRewrapForMemberRequest{
		WrappedForMeB64: "AA==", WrappingAlg: wrapLabel, OtherPublicKey: evidencePEM, OwnerAccountID: evidenceOwner, OtherAccountID: evidencePeer,
	}
	archive := ArchiveUnwrapAndRewrapRequest{
		WrappedForArchiveB64: "AA==", WrappingAlg: wrapLabel, RecipientPublicKey: evidencePEM, OwnerAccountID: evidenceOwner, RecipientAccountID: evidencePeer,
	}
	evaluate := PeerKeyChainEvaluateRequest{
		OwnerAccountID: evidenceOwner, AccountID: evidencePeer, PublicKey: evidencePEM,
		EncryptionPublicKey: evidencePEM, EncryptionKeySignature: "AA==",
	}
	recipient := DEKRewrapRecipient{AccountID: evidencePeer, PublicKey: evidencePEM}
	many := func(r DEKRewrapRecipient) error {
		return DEKUnwrapAndRewrapForManyRequest{WrappedForMeB64: "AA==", WrappingAlg: wrapLabel, OwnerAccountID: evidenceOwner, Recipients: []DEKRewrapRecipient{r}}.Validate()
	}
	combine := func(r DEKRewrapRecipient) error {
		share := RewrappedShareInput{WrappedKey: "AA==", Ciphertext: "AA==", WrappingAlg: envelopeLabel}
		return ArchiveQuorumCombineAndRewrapRequest{
			RewrappedShares: []RewrappedShareInput{share, share}, WrappedOldDEKB64: "AA==", WrappingAlg: wrapLabel,
			OwnerAccountID: evidenceOwner, Recipients: []DEKRewrapRecipient{r},
		}.Validate()
	}

	type form struct {
		name string
		// with validates the request carrying evidence, allowed or not.
		with func(evidence *KeyTransparencyEvidence, allowed bool) error
	}
	listed := func(validate func(DEKRewrapRecipient) error, clear func(*DEKRewrapRecipient)) func(*KeyTransparencyEvidence, bool) error {
		return func(evidence *KeyTransparencyEvidence, allowed bool) error {
			r := recipient
			r.EncryptionKeyEvidence = evidence
			if !allowed {
				clear(&r)
			}
			return validate(r)
		}
	}
	noAccount := func(r *DEKRewrapRecipient) { r.AccountID = "" }
	orgArchive := func(r *DEKRewrapRecipient) { r.AccountID, r.OrgArchive = "", true }
	for _, f := range []form{
		{"dek_rewrap_for_member", func(evidence *KeyTransparencyEvidence, allowed bool) error {
			r := member
			r.EncryptionKeyEvidence = evidence
			if !allowed {
				r.OwnerAccountID, r.OtherAccountID = "", ""
			}
			return r.Validate()
		}},
		{"archive_unwrap_and_rewrap", func(evidence *KeyTransparencyEvidence, allowed bool) error {
			r := archive
			r.EncryptionKeyEvidence = evidence
			if !allowed {
				r.RecipientAccountID, r.ArchiveRecipientAccountID = "", evidencePeer
			}
			return r.Validate()
		}},
		{"peer_key_chain_evaluate", func(evidence *KeyTransparencyEvidence, allowed bool) error {
			r := evaluate
			r.EncryptionKeyEvidence = evidence
			if !allowed {
				r.EncryptionPublicKey, r.EncryptionKeySignature = "", ""
			}
			return r.Validate()
		}},
		{"many, no account", listed(many, noAccount)},
		{"many, org_archive", listed(many, orgArchive)},
		{"combine, no account", listed(combine, noAccount)},
		{"combine, org_archive", listed(combine, orgArchive)},
	} {
		if err := f.with(nil, true); err != nil {
			t.Errorf("%s without evidence: %v", f.name, err)
		}
		if err := f.with(nil, false); err != nil {
			t.Errorf("%s, the form that takes none, without evidence: %v", f.name, err)
		}
		if err := f.with(testEvidence(), true); err != nil {
			t.Errorf("%s with evidence: %v", f.name, err)
		}
		if err := f.with(testEvidence(), false); err == nil {
			t.Errorf("%s: evidence with nothing to be about was accepted", f.name)
		}
		for what, edit := range map[string]func(*KeyTransparencyEvidence){
			"no statement":             func(e *KeyTransparencyEvidence) { e.StatementB64 = "" },
			"a statement not Base64":   func(e *KeyTransparencyEvidence) { e.StatementB64 = "%%%" },
			"an oversized salt":        func(e *KeyTransparencyEvidence) { e.SaltB64 = strings.Repeat("A", 129) },
			"an oversized checkpoint":  func(e *KeyTransparencyEvidence) { e.CheckpointB64 = strings.Repeat("A", 90*1024+1) },
			"too many inclusion nodes": func(e *KeyTransparencyEvidence) { e.InclusionProofB64 = make([]string, 65) },
			"an oversized proof node":  func(e *KeyTransparencyEvidence) { e.ConsistencyProofB64 = []string{strings.Repeat("A", 129)} },
		} {
			bad := testEvidence()
			edit(bad)
			if err := f.with(bad, true); err == nil {
				t.Errorf("%s with %s was accepted", f.name, what)
			}
		}
	}
}

// The member digest lists its fields by hand, so an absent proof contributes
// null; the recipient of a batch is hashed as it is encoded, so there it
// contributes nothing. Both change with the proof, which is what keeps one
// from being replaced between the prepare and the wrap.
func TestRewrapRequestDigestsCoverTheEncryptionKeyEvidence(t *testing.T) {
	member := DEKRewrapForMemberRequest{WrappedForMeB64: "AA==", WrappingAlg: wrapLabel, OtherPublicKey: "key", OwnerAccountID: "owner", OtherAccountID: "peer"}
	digest := func(r DEKRewrapForMemberRequest) [32]byte {
		sum, err := GroupRewrapMemberRequestDigest(r)
		if err != nil {
			t.Fatal(err)
		}
		return sum
	}
	const canonical = `{"domain":"dragpass:group-rewrap-member-request:v1","wrapped_for_me_b64":"AA==","wrapping_alg":"rsa-oaep-sha256-2048","other_public_key":"key",` +
		`"other_encryption_public_key":"","other_encryption_key_signature":"","owner_account_id":"owner","other_account_id":"peer",` +
		`"rotation_statements":null,"enrollment_evidence":null,"encryption_key_evidence":null,"grant_context":null}`
	if digest(member) != sha256.Sum256([]byte(canonical)) {
		t.Fatal("the member digest is not over the documented fields")
	}
	with := member
	with.EncryptionKeyEvidence = testEvidence()
	changed := with
	changed.EncryptionKeyEvidence = testEvidence()
	changed.EncryptionKeyEvidence.LeafIndex++
	if digest(with) == digest(member) || digest(with) == digest(changed) {
		t.Fatal("the member digest does not cover the evidence")
	}
	swapped := member
	swapped.EnrollmentEvidence = testEvidence()
	if digest(swapped) == digest(with) {
		t.Fatal("the member digest does not tell the two proofs apart")
	}

	many := func(evidence *KeyTransparencyEvidence) [32]byte {
		sum, err := GroupRewrapManyRequestDigest(DEKUnwrapAndRewrapForManyRequest{
			WrappedForMeB64: "AA==", WrappingAlg: wrapLabel, OwnerAccountID: "owner",
			Recipients: []DEKRewrapRecipient{{AccountID: "first", PublicKey: "a"}, {AccountID: "second", PublicKey: "b", EncryptionKeyEvidence: evidence}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return sum
	}
	if many(nil) == many(testEvidence()) || many(testEvidence()) == many(changed.EncryptionKeyEvidence) {
		t.Fatal("the batch digest does not cover the evidence of a later recipient")
	}
	encoded, err := json.Marshal(DEKRewrapRecipient{AccountID: "first", PublicKey: "a"})
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != `{"account_id":"first","public_key":"a"}` {
		t.Fatalf("a recipient without evidence encodes as %s", encoded)
	}
}

// Every form carries the field under the same name.
func TestEncryptionKeyEvidenceWireName(t *testing.T) {
	for name, request := range map[string]any{
		"dek_rewrap_for_member":     DEKRewrapForMemberRequest{EncryptionKeyEvidence: testEvidence()},
		"a listed recipient":        DEKRewrapRecipient{EncryptionKeyEvidence: testEvidence()},
		"archive_unwrap_and_rewrap": ArchiveUnwrapAndRewrapRequest{EncryptionKeyEvidence: testEvidence()},
		"peer_key_chain_evaluate":   PeerKeyChainEvaluateRequest{EncryptionKeyEvidence: testEvidence()},
	} {
		encoded, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(encoded), `"encryption_key_evidence":{"statement_b64":"c3RhdGVtZW50","salt_b64":"","checkpoint_b64":"","leaf_index":0,"inclusion_proof_b64":[],"previous_tree_size":0,"consistency_proof_b64":[]}`) {
			t.Errorf("%s = %s", name, encoded)
		}
	}
}
