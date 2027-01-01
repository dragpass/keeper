package handlers

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

func TestCommitAdmissionRejectsRosterSignatureAsReceipt(t *testing.T) {
	f := newChatStateFixture(t)
	commit := []byte("admitted MLS commit")
	sum := sha256.Sum256(commit)
	a := proto.MLSCommitAttestation{MemberAccountIDs: []string{chatAccountID}, ServerKeyVersion: msgServerKeyVersion}
	sig, err := crypto.SignData(cryptotest.Private(f.key), proto.MLSCommitAttestationCanonical(chatConvID, 3, hex.EncodeToString(sum[:]), a))
	if err != nil {
		t.Fatal(err)
	}
	a.Signature = base64.StdEncoding.EncodeToString(sig)
	raw, err := json.Marshal(map[string]any{
		"member_account_ids": a.MemberAccountIDs, "server_key_version": a.ServerKeyVersion, "signature": a.Signature,
		"admission": map[string]any{"admitted_at": f.deps.Now().Unix(), "server_key_version": msgServerKeyVersion, "signature": a.Signature},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatal(err)
	}
	if verifyCommitAttestation(f.deps, chatConvID, 3, commit, &a) {
		t.Fatal("roster signature accepted as admission receipt")
	}
}

func TestCommitAdmissionVerifiesExactBinding(t *testing.T) {
	f := newChatStateFixture(t)
	commit := []byte("admitted MLS commit")
	sum := sha256.Sum256(commit)
	digest := hex.EncodeToString(sum[:])
	a := proto.MLSCommitAttestation{MemberAccountIDs: []string{chatAccountID}, ServerKeyVersion: msgServerKeyVersion}
	sign := func(canonical string) string {
		t.Helper()
		sig, err := crypto.SignData(cryptotest.Private(f.key), canonical)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(sig)
	}
	a.Signature = sign(proto.MLSCommitAttestationCanonical(chatConvID, 3, digest, a))
	receipt := proto.MLSCommitAdmission{AdmittedAt: f.deps.Now().Unix() - 60, ServerKeyVersion: msgServerKeyVersion}
	receipt.Signature = sign(proto.MLSCommitAdmissionCanonical(chatConvID, 3, digest, receipt))
	a.Admission = &receipt
	if !verifyCommitAttestation(f.deps, chatConvID, 3, commit, &a) {
		t.Fatal("valid historical receipt refused")
	}
	// A signed time ahead of this Keeper's clock still verifies here: only
	// a handover succession judged at it refuses it (mls.Cipher), so a
	// Keeper clock behind the database does not stall other Commits.
	ahead := receipt
	ahead.AdmittedAt = f.deps.Now().Unix() + 30
	ahead.Signature = sign(proto.MLSCommitAdmissionCanonical(chatConvID, 3, digest, ahead))
	future := a
	future.Admission = &ahead
	if !verifyCommitAttestation(f.deps, chatConvID, 3, commit, &future) {
		t.Fatal("a valid receipt with a future signed time was refused")
	}
	for name, change := range map[string]func(*proto.MLSCommitAdmission){
		"time":        func(r *proto.MLSCommitAdmission) { r.AdmittedAt++ },
		"key version": func(r *proto.MLSCommitAdmission) { r.ServerKeyVersion++ },
		"different commit": func(r *proto.MLSCommitAdmission) {
			r.Signature = sign(proto.MLSCommitAdmissionCanonical(chatConvID, 3, "different-digest", *r))
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := receipt
			change(&changed)
			candidate := a
			candidate.Admission = &changed
			if verifyCommitAttestation(f.deps, chatConvID, 3, commit, &candidate) {
				t.Fatal("invalid receipt accepted")
			}
		})
	}
}
