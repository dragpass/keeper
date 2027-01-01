package handlers

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// Uses a real API route response, never a locally reconstructed signature.
// No production key or OS keychain is accessed by this test.
func TestCommitAdmissionFromAPIRoute(t *testing.T) {
	path := os.Getenv("DRAGPASS_ADMISSION_WIRE_IN")
	if path == "" {
		t.Skip("cross-repository API fixture not provided")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot read API fixture")
	}
	var fixture struct {
		ConversationID string `json:"conversation_id"`
		PublicKey      string `json:"public_key"`
		Row            struct {
			Epoch       uint64                      `json:"epoch"`
			CommitB64   string                      `json:"commit_b64"`
			Attestation *proto.MLSCommitAttestation `json:"commit_attestation"`
		} `json:"row"`
	}
	if json.Unmarshal(raw, &fixture) != nil {
		t.Fatal("invalid API fixture")
	}
	a := fixture.Row.Attestation
	if a == nil || a.Admission == nil {
		t.Fatal("missing API receipt")
	}
	if a.Validate("commit_attestation") != nil {
		t.Fatal("invalid receipt shape")
	}
	public, err := cryptotest.ParsePublicKey(fixture.PublicKey)
	if err != nil {
		t.Fatal("invalid fixture public key")
	}
	commit, err := base64.StdEncoding.DecodeString(fixture.Row.CommitB64)
	if err != nil {
		t.Fatal("invalid fixture Commit")
	}
	d := Deps{ServerKeyVerifier: msgTestVerifier{version: a.ServerKeyVersion, public: public}, Clock: func() time.Time { return time.Unix(a.Admission.AdmittedAt+3600, 0) }}
	if !verifyCommitAttestation(d, fixture.ConversationID, fixture.Row.Epoch, commit, a) {
		t.Fatal("API receipt refused by Keeper")
	}
	for _, name := range []string{"time", "version", "signature", "roster-as-receipt", "conversation", "epoch", "commit"} {
		t.Run(name, func(t *testing.T) {
			changed := *a
			receipt := *a.Admission
			changed.Admission = &receipt
			conv, epoch := fixture.ConversationID, fixture.Row.Epoch
			bytes := append([]byte(nil), commit...)
			switch name {
			case "time":
				receipt.AdmittedAt++
			case "version":
				receipt.ServerKeyVersion++
			case "signature":
				receipt.Signature = "AA=="
			case "roster-as-receipt":
				receipt.Signature = a.Signature
			case "conversation":
				conv = chatConvID
			case "epoch":
				epoch++
			case "commit":
				bytes = append(bytes, 0)
			}
			if verifyCommitAttestation(d, conv, epoch, bytes, &changed) {
				t.Fatal("modified API evidence accepted")
			}
		})
	}
}
