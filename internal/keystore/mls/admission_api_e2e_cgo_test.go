//go:build mls && cgo

package mls_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/chatstate"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/mls"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// Cross-repository component evidence: the API GET signs a seeded real Commit,
// signatures are checked, then the real MLS receiver applies the admission rule.
// This does not exercise API POST admission or the Keeper RPC authorization gate.
func TestSuccession_APISignedAdmission(t *testing.T) {
	api := os.Getenv("DRAGPASS_ADMISSION_API_REPO")
	if api == "" {
		t.Skip("API checkout not supplied")
	}
	for _, tc := range []struct {
		name     string
		deadline bool
	}{{"timely history", false}, {"deadline history", true}} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSuccession(t)
			h := s.signedHandover(t, s.decl)
			commit := s.craft(t, encode(t, h))
			before, err := s.carolS.Epoch()
			if err != nil {
				t.Fatal(err)
			}
			at := h.IssuedAt
			if tc.deadline {
				at = h.ExpiresAt
			}
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.json"), filepath.Join(dir, "output.json")
			raw, err := json.Marshal(map[string]any{"conversation_id": conv, "epoch": before + 1, "commit": commit, "admitted_at": at, "members": []string{accountA, accountB, accountC}})
			if err != nil {
				t.Fatal("cannot encode public fixture")
			}
			if err = os.WriteFile(input, raw, 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, "go", "test", "./pkg/api/v1", "-run", "^TestExportCommitAdmissionWireFixture$", "-count=1")
			cmd.Dir = api
			cmd.Env = append(os.Environ(), "DRAGPASS_ADMISSION_MLS_ROW_IN="+input, "DRAGPASS_ADMISSION_WIRE_OUT="+output)
			// API fixture logs can contain synthetic authentication data. Never print them.
			if err = cmd.Run(); err != nil {
				t.Fatal("API fixture export failed")
			}
			raw, err = os.ReadFile(output)
			if err != nil {
				t.Fatal(err)
			}
			var wire struct {
				ConversationID string `json:"conversation_id"`
				PublicKey      string `json:"public_key"`
				Row            struct {
					Epoch       uint64                      `json:"epoch"`
					Commit      string                      `json:"commit_b64"`
					Attestation *proto.MLSCommitAttestation `json:"commit_attestation"`
				} `json:"row"`
			}
			if json.Unmarshal(raw, &wire) != nil {
				t.Fatal("invalid API response")
			}
			a := wire.Row.Attestation
			if wire.ConversationID != conv || wire.Row.Epoch != before+1 || wire.Row.Commit != base64.StdEncoding.EncodeToString(commit) || a == nil || a.Admission == nil || a.Admission.AdmittedAt != at {
				t.Fatal("API response binding mismatch")
			}
			key, err := crypto.ParsePublicKey(wire.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(commit)
			for _, signed := range []struct{ canonical, signature string }{
				{proto.MLSCommitAttestationCanonical(conv, before+1, hex.EncodeToString(digest[:]), *a), a.Signature},
				{proto.MLSCommitAdmissionCanonical(conv, before+1, hex.EncodeToString(digest[:]), *a.Admission), a.Admission.Signature},
			} {
				sig, e := base64.StdEncoding.DecodeString(signed.signature)
				if e != nil || crypto.VerifySignature(key, signed.canonical, sig) != nil {
					t.Fatal("API signature invalid")
				}
			}
			cipher := mls.NewCipher(s.carolS, s.carol.verifier())
			cipher.SetClock(func() time.Time { return time.Unix(h.ExpiresAt+86400, 0) })
			cipher.SetVerifiedAdmissionTime(a.Admission.AdmittedAt)
			// The fixture does not seed the API handshake cursor; sequencing is tested separately.
			_, err = s.carolStore.Receive(conv, noWatermark, chatstate.ReceiveRequest{Seq: 10, Message: commit}, cipher)
			if tc.deadline {
				var blocked *chatstate.SyncBlockedError
				if !errors.As(err, &blocked) || blocked.Block.Cause != chatstate.SyncBlockUnauthorizedCommit {
					t.Fatal("deadline did not fail at succession authorization")
				}
				_, e := mls.Restore(s.carolStore, conv, noWatermark, s.carolS)
				if e != nil {
					t.Fatal(e)
				}
				after, e := s.carolS.Epoch()
				if e != nil || after != before {
					t.Fatal("refusal changed persisted epoch")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				after, e := s.carolS.Epoch()
				if e != nil || after != before+1 {
					t.Fatal("history not applied")
				}
				roster, e := s.carolS.Roster()
				if e != nil {
					t.Fatal(e)
				}
				old, newLeaf := false, false
				for _, leaf := range roster {
					account, device, _ := mls.ParseCredentialIdentity(leaf.Identity)
					if account == accountB {
						old = old || device == device1
						newLeaf = newLeaf || device == device2
					}
				}
				if old || !newLeaf {
					t.Fatal("replacement roster incorrect")
				}
			}
		})
	}
}
