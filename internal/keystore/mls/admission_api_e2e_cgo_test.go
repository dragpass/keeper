//go:build mls && cgo

package mls_test

import (
	"bytes"
	"context"
	"crypto/rsa"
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

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/handlers"
	"github.com/dragpass/keeper/internal/keystore/mls"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/secure"
)

// Cross-repository component evidence: stored-history cases seed a Commit,
// while posted-history submits it through the API before fetching its receipt.
// The Keeper handler verifies and applies it; the dispatcher gate is not tested.
func TestSuccession_APISignedAdmission(t *testing.T) {
	api := os.Getenv("DRAGPASS_ADMISSION_API_REPO")
	if api == "" {
		t.Skip("API checkout not supplied")
	}
	for _, tc := range []struct {
		name     string
		deadline bool
		posted   bool
	}{{"timely history", false, false}, {"deadline history", true, false}, {"posted history", false, true}} {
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
			raw, err := json.Marshal(map[string]any{"conversation_id": conv, "epoch": before + 1, "commit": commit, "admitted_at": at, "members": []string{accountA, accountB, accountC}, "handover": h.Wire()})
			if err != nil {
				t.Fatal("cannot encode public fixture")
			}
			if err = os.WriteFile(input, raw, 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			exportTest := "^TestExportCommitAdmissionWireFixture$"
			if tc.posted {
				exportTest = "^TestExportPostedCommitAdmissionWireFixture$"
			}
			cmd := exec.CommandContext(ctx, "go", "test", "./pkg/api/v1", "-run", exportTest, "-count=1")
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
					Seq         uint64                      `json:"seq"`
					Epoch       uint64                      `json:"epoch"`
					Commit      string                      `json:"commit_b64"`
					Attestation *proto.MLSCommitAttestation `json:"commit_attestation"`
				} `json:"row"`
			}
			if json.Unmarshal(raw, &wire) != nil {
				t.Fatal("invalid API response")
			}
			a := wire.Row.Attestation
			if wire.ConversationID != conv || wire.Row.Epoch != before+1 || wire.Row.Commit != base64.StdEncoding.EncodeToString(commit) || a == nil || a.Admission == nil || (!tc.posted && a.Admission.AdmittedAt != at) || (tc.posted && (a.Admission.AdmittedAt < h.IssuedAt || a.Admission.AdmittedAt >= h.ExpiresAt)) {
				t.Fatal("API response binding mismatch")
			}
			key, err := cryptotest.ParsePublicKey(wire.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(commit)
			for _, signed := range []struct{ canonical, signature string }{
				{proto.MLSCommitAttestationCanonical(conv, before+1, hex.EncodeToString(digest[:]), *a), a.Signature},
				{proto.MLSCommitAdmissionCanonical(conv, before+1, hex.EncodeToString(digest[:]), *a.Admission), a.Admission.Signature},
			} {
				sig, e := base64.StdEncoding.DecodeString(signed.signature)
				if e != nil || crypto.VerifySignature(cryptotest.Public(key), signed.canonical, sig) != nil {
					t.Fatal("API signature invalid")
				}
			}
			// Record the joined epoch as HandleMLSJoin does; SaveGroupState alone
			// deliberately does not set handshake ordering metadata.
			blob, e := s.carolS.Flush()
			if e != nil {
				t.Fatal(e)
			}
			roster, e := s.carolS.Roster()
			if e != nil {
				t.Fatal(e)
			}
			var ownLeaf uint32
			found := false
			for _, leaf := range roster {
				account, _, _ := mls.ParseCredentialIdentity(leaf.Identity)
				if account == accountC {
					ownLeaf = leaf.Index
					found = true
				}
			}
			if !found {
				t.Fatal("receiver leaf absent")
			}
			_, e = s.carolStore.SaveJoinedGroupState(conv, noWatermark, blob, before, ownLeaf, nil)
			secure.Zeroize(blob)
			if e != nil {
				t.Fatal(e)
			}
			now := h.ExpiresAt + 86400
			// A separate local permit key exercises the handler permit gate.
			// The admission remains signed only by the API fixture's key.
			permit := proto.ChatStatePermit{AccountID: accountC, OrgID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", ConversationID: conv, PendingRemovalAccountIDs: []string{}, PendingLeafReplacements: []proto.ChatStateLeafReplacement{}, PendingDeviceRevocations: []proto.MLSDeviceRef{}, IssuedAt: now, ExpiresAt: now + proto.ChatStatePermitTTLSeconds, ServerKeyVersion: 90001}
			sig, e := crypto.SignData(cryptotest.Private(s.carol.priv), proto.ChatStatePermitCanonical(permit))
			if e != nil {
				t.Fatal(e)
			}
			permit.Signature = base64.StdEncoding.EncodeToString(sig)
			d := s.carol.deps
			d.Clock = func() time.Time { return time.Unix(now, 0) }
			d.ServerKeyVerifier = admissionInteropKeys{a.ServerKeyVersion: key, 90001: &s.carol.priv.PublicKey}
			request := proto.MLSProcessRequest{Permit: permit, OrgID: permit.OrgID, ConversationID: conv, Seq: wire.Row.Seq, Epoch: before + 1, CommitB64: wire.Row.Commit, CommitAttestation: a}
			for _, mutation := range []string{"signature", "admission time"} {
				t.Run(mutation, func(t *testing.T) {
					candidate := request
					attestation := *a
					receipt := *a.Admission
					if mutation == "signature" {
						receipt.Signature = "AA=="
					} else {
						receipt.AdmittedAt++
					}
					attestation.Admission = &receipt
					candidate.CommitAttestation = &attestation
					beforeBlob, e := s.carolStore.LoadGroupState(conv, noWatermark)
					if e != nil {
						t.Fatal(e)
					}
					defer secure.Zeroize(beforeBlob)
					raw, e := json.Marshal(candidate)
					if e != nil {
						t.Fatal(e)
					}
					refused := handlers.HandleMLSProcess(d, raw)
					if refused.Success || refused.ErrorCode != string(errs.ErrCodeChatStateNotAuthorized) {
						t.Fatal("tampered API receipt not refused by handler authorization")
					}
					afterBlob, e := s.carolStore.LoadGroupState(conv, noWatermark)
					if e != nil {
						t.Fatal(e)
					}
					defer secure.Zeroize(afterBlob)
					if !bytes.Equal(beforeBlob, afterBlob) {
						t.Fatal("tampered receipt changed stored MLS state")
					}
				})
			}
			payload, e := json.Marshal(request)
			if e != nil {
				t.Fatal(e)
			}
			response := handlers.HandleMLSProcess(d, payload)

			if tc.deadline {
				if response.Success || response.ErrorCode != string(errs.ErrCodeChatMLSRowRefused) {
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
				if !response.Success {
					t.Fatalf("handler refused timely history: %s", response.ErrorCode)
				}
				if _, e := mls.Restore(s.carolStore, conv, noWatermark, s.carolS); e != nil {
					t.Fatal(e)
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

// Unknown versions fail closed; no permissive fixture verifier reaches Process.
type admissionInteropKeys map[uint]*rsa.PublicKey

func (keys admissionInteropKeys) Verify(data, signature string, version uint) error {
	key := keys[version]
	if key == nil {
		return errors.New("unknown fixture server key")
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return err
	}
	return crypto.VerifySignature(cryptotest.Public(key), data, sig)
}

func (keys admissionInteropKeys) VerifyLabeled(string, string, uint, string) error {
	return errors.New("no labeled signature is expected here")
}
