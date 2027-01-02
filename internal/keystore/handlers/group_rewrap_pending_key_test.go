package handlers

import (
	"encoding/base64"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

func TestPendingKeyRewrapRefusesCallerChosenTarget(t *testing.T) {
	f := newAuditFixture(t)
	pending, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := keychain.StagePendingAccountKeys(f.store, testdouble.AccountKeysOf(pending, f.v.AccountID)); err != nil {
		t.Fatal(err)
	}
	request := proto.DEKRewrapForMemberRequest{
		WrappedForMeB64: f.wrapToMe(t, f.pubPEM, legacyContext(f.v)),
		WrappingAlg:     wrapLabel,
		OtherPublicKey:  f.pubPEM,
	}
	if response := HandleDEKRewrapToPendingKey(f.deps, request); response.Success {
		t.Fatal("active key accepted as rotation's pending target")
	}
	request.OtherPublicKey = pending.PublicKey
	withEvidence := request
	withEvidence.EncryptionKeyEvidence = &proto.KeyTransparencyEvidence{StatementB64: "AA=="}
	if response := HandleDEKRewrapToPendingKey(f.deps, withEvidence); response.Success || response.ErrorCode != "not_found" {
		t.Fatalf("a rewrap to the pending key took encryption key evidence: %+v", response)
	}
	response := HandleDEKRewrapToPendingKey(f.deps, request)
	if !response.Success {
		t.Fatalf("Keeper-held pending key refused: %s", response.ErrorCode)
	}
	if label := response.Data.(proto.DEKRewrapForMemberResponseData).WrappingAlg; label != wrapLabel {
		t.Fatalf("the rewrap is labelled %q", label)
	}
	out, err := base64.StdEncoding.DecodeString(response.Data.(proto.DEKRewrapForMemberResponseData).EncryptedForOtherB64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unwrapGrant(encryptionPrivateOf(t, pending.PublicKey), out, wrapLabel, nil); err != nil {
		t.Fatalf("the rewrap does not open with the pending encryption key: %v", err)
	}
}
