package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"testing"
	"time"

	keepercrypto "github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/keytransparency"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
	formatlog "github.com/transparency-dev/formats/log"
	formatnote "github.com/transparency-dev/formats/note"
	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/mod/sumdb/note"
)

func TestKeyTransparencyMonitorVerifiesAndClassifiesAccountEvents(t *testing.T) {
	accountID := "00000000-0000-4000-8000-000000000001"
	oldKey, err := keepercrypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := keepercrypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	oldPrivate, err := cryptotest.ParsePrivateKey(oldKey.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	newPrivate, err := cryptotest.ParsePrivateKey(newKey.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	rotation := proto.KeyRotationStatement{
		AccountID: accountID, OldFingerprint: keepercrypto.AccountKeyFingerprint([]byte(oldKey.PublicKey)),
		NewFingerprint: keepercrypto.AccountKeyFingerprint([]byte(newKey.PublicKey)), RotatedAt: 1700000000,
		Reason:       proto.KeyRotationReasonVoluntary,
		OldPublicKey: base64.StdEncoding.EncodeToString([]byte(oldKey.PublicKey)),
		NewPublicKey: base64.StdEncoding.EncodeToString([]byte(newKey.PublicKey)),
	}
	oldSignature, err := keepercrypto.SignData(cryptotest.Private(oldPrivate), rotation.Canonical())
	if err != nil {
		t.Fatal(err)
	}
	newSignature, err := keepercrypto.SignData(cryptotest.Private(newPrivate), rotation.Canonical())
	if err != nil {
		t.Fatal(err)
	}
	rotation.OldSignature = base64.StdEncoding.EncodeToString(oldSignature)
	rotation.NewSignature = base64.StdEncoding.EncodeToString(newSignature)
	statement, err := keytransparency.EncodeAccountKeyRotationStatement(rotation)
	if err != nil {
		t.Fatal(err)
	}
	evidence, trust := signedStatementEvidence(t, statement)
	store := testdouble.NewMemorySecretStore()
	deps, _, _ := newTestDeps(t)
	deps.Store = store
	deps.KeyTransparency = keytransparency.Gate{Trust: trust}
	request := proto.KeyTransparencyMonitorRequest{
		AccountID: accountID,
		Events: []proto.KeyTransparencyMonitorEventRequest{{
			EventID: "00000000-0000-4000-8000-000000000002", SourceType: keytransparency.StatementAccountKeyRotation,
			Evidence: evidence,
		}},
	}
	response := HandleKeyTransparencyMonitor(deps, request)
	if !response.Success {
		t.Fatalf("monitor failed: %s (%s)", response.Error, response.ErrorCode)
	}
	result := response.Data.(proto.KeyTransparencyMonitorResponse)
	if result.Checked != 1 || result.CheckpointSize != 1 || len(result.Events) != 1 || result.Events[0].KnownOnThisDevice {
		t.Fatalf("first scan result = %+v", result)
	}
	pendingID, err := keychain.PendingKeyTransparencyEventID([]byte(newKey.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if err := keychain.StageKeyTransparencyEvent(store, accountID, pendingID, statement); err != nil {
		t.Fatal(err)
	}
	if err := keychain.PromoteKeyTransparencyEvent(store, pendingID); err != nil {
		t.Fatal(err)
	}
	response = HandleKeyTransparencyMonitor(deps, request)
	if !response.Success || !response.Data.(proto.KeyTransparencyMonitorResponse).Events[0].KnownOnThisDevice {
		t.Fatalf("known event was not recognized: %+v", response)
	}
	request.Events[0].SourceType = keytransparency.StatementMLSLeafBinding
	if refused := HandleKeyTransparencyMonitor(deps, request); refused.Success {
		t.Fatal("accepted a source type that did not match the signed statement")
	}
}

func TestKeyTransparencyMonitorVerifiesAccountEnrollment(t *testing.T) {
	accountID := "00000000-0000-4000-8000-000000000001"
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
	canonical := proto.AccountKeyEnrollmentCanonical(accountID, fingerprint)
	signature, err := keepercrypto.SignData(cryptotest.Private(privateKey), canonical)
	if err != nil {
		t.Fatal(err)
	}
	statement, err := keytransparency.EncodeAccountKeyEnrollmentStatement(accountID, fingerprint, pem, signature)
	if err != nil {
		t.Fatal(err)
	}
	evidence, trust := signedStatementEvidence(t, statement)
	deps, _, _ := newTestDeps(t)
	deps.KeyTransparency = keytransparency.Gate{Trust: trust}
	request := proto.KeyTransparencyMonitorRequest{
		AccountID: accountID,
		Events: []proto.KeyTransparencyMonitorEventRequest{{
			EventID: "00000000-0000-4000-8000-000000000002", SourceType: keytransparency.StatementAccountKeyEnrollment,
			Evidence: evidence,
		}},
	}
	response := HandleKeyTransparencyMonitor(deps, request)
	if !response.Success {
		t.Fatalf("monitor failed: %s (%s)", response.Error, response.ErrorCode)
	}
	result := response.Data.(proto.KeyTransparencyMonitorResponse)
	if result.Checked != 1 || result.CheckpointSize != 1 || len(result.Events) != 1 {
		t.Fatalf("unexpected enrollment result: %+v", result)
	}
	event := result.Events[0]
	if event.SourceType != keytransparency.StatementAccountKeyEnrollment || event.Fingerprint != fingerprint || event.Reason != "enroll" || event.KnownOnThisDevice {
		t.Fatalf("unexpected enrollment verdict: %+v", event)
	}
	request.Events[0].SourceType = keytransparency.StatementAccountKeyRotation
	if refused := HandleKeyTransparencyMonitor(deps, request); refused.Success {
		t.Fatal("accepted an event source that did not match the signed enrollment statement")
	}
}

// The enrollment of the key this Keeper holds is its own signup: the
// statement carries that key's signature, which only a holder of the private
// key can make. Signup stages no statement, so the digest record alone would
// report every account's own enrollment as unfamiliar.
func TestKeyTransparencyMonitorKnowsTheEnrollmentOfItsOwnKey(t *testing.T) {
	accountID := "00000000-0000-4000-8000-000000000001"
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
	signature, err := keepercrypto.SignData(cryptotest.Private(privateKey), proto.AccountKeyEnrollmentCanonical(accountID, fingerprint))
	if err != nil {
		t.Fatal(err)
	}
	statement, err := keytransparency.EncodeAccountKeyEnrollmentStatement(accountID, fingerprint, pem, signature)
	if err != nil {
		t.Fatal(err)
	}
	evidence, trust := signedStatementEvidence(t, statement)
	deps, _, _ := newTestDeps(t)
	deps.KeyTransparency = keytransparency.Gate{Trust: trust}
	if err := keychain.SavePublicKey(deps.Store, pair.PublicKey); err != nil {
		t.Fatal(err)
	}
	request := proto.KeyTransparencyMonitorRequest{
		AccountID: accountID,
		Events: []proto.KeyTransparencyMonitorEventRequest{{
			EventID: "00000000-0000-4000-8000-000000000002", SourceType: keytransparency.StatementAccountKeyEnrollment,
			Evidence: evidence,
		}},
	}

	response := HandleKeyTransparencyMonitor(deps, request)

	if !response.Success {
		t.Fatalf("monitor failed: %s (%s)", response.Error, response.ErrorCode)
	}
	if event := response.Data.(proto.KeyTransparencyMonitorResponse).Events[0]; !event.KnownOnThisDevice {
		t.Fatalf("the enrollment of this Keeper's own key reads as unfamiliar: %+v", event)
	}
}

func signedStatementEvidence(t *testing.T, statement []byte) (proto.KeyTransparencyEvidence, *keytransparency.Trust) {
	t.Helper()
	evidence, trust := signedAccountEvidence(t, statement)
	return evidence[0], trust
}

// Build one checkpoint for every statement of a call, so the proofs agree with
// the same persistent anchor. The log and witness keys are the same at every
// call, so a second call is another state of the same log.
func signedAccountEvidence(t *testing.T, statements ...[]byte) ([]proto.KeyTransparencyEvidence, *keytransparency.Trust) {
	t.Helper()
	if len(statements) < 1 {
		t.Fatal("expected a statement")
	}
	logPrivate, logPublic, err := note.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{0x31}, 4096)), "dragpass.test/log")
	if err != nil {
		t.Fatal(err)
	}
	logSigner, err := note.NewSigner(logPrivate)
	if err != nil {
		t.Fatal(err)
	}
	logVerifier, err := note.NewVerifier(logPublic)
	if err != nil {
		t.Fatal(err)
	}
	witnessSigners := make([]note.Signer, 2)
	witnessVerifiers := make([]note.Verifier, 2)
	for index := range witnessSigners {
		private, public, err := note.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{byte(index + 0x41)}, 4096)), string(rune('a'+index))+".witness")
		if err != nil {
			t.Fatal(err)
		}
		witnessSigners[index], err = formatnote.NewSignerForCosignatureV1(private)
		if err != nil {
			t.Fatal(err)
		}
		witnessVerifiers[index], err = formatnote.NewVerifierForCosignatureV1(public)
		if err != nil {
			t.Fatal(err)
		}
	}
	trust := &keytransparency.Trust{
		ConfigDigest: "test-trust-config", Origin: "dragpass.test/log", LogVerifier: logVerifier, WitnessVerifiers: witnessVerifiers,
		Quorum: 2, MaxCheckpointAge: time.Hour, FutureSkew: time.Minute,
	}
	salt := bytes.Repeat([]byte{0x53}, 32)
	leaves := make([][]byte, len(statements))
	for i, statement := range statements {
		commitInput := append([]byte("dragpass.kt.leaf.v1\x00"), salt...)
		commitInput = binary.BigEndian.AppendUint32(commitInput, uint32(len(statement)))
		commitInput = append(commitInput, statement...)
		commitment := sha256.Sum256(commitInput)
		leaves[i] = rfc6962.DefaultHasher.HashLeaf(commitment[:])
	}
	checkpoint := formatlog.Checkpoint{Origin: trust.Origin, Size: uint64(len(leaves)), Hash: merkleRoot(leaves)}
	raw, err := note.Sign(&note.Note{Text: string(checkpoint.Marshal())}, logSigner)
	if err != nil {
		t.Fatal(err)
	}
	verifiers := append([]note.Verifier{logVerifier}, witnessVerifiers...)
	signed, err := note.Open(raw, note.VerifierList(verifiers...))
	if err != nil {
		t.Fatal(err)
	}
	for _, signer := range witnessSigners {
		raw, err = note.Sign(signed, signer)
		if err != nil {
			t.Fatal(err)
		}
		signed, err = note.Open(raw, note.VerifierList(verifiers...))
		if err != nil {
			t.Fatal(err)
		}
	}
	proofs := make([]proto.KeyTransparencyEvidence, len(statements))
	for i, statement := range statements {
		proofs[i] = proto.KeyTransparencyEvidence{StatementB64: base64.StdEncoding.EncodeToString(statement), SaltB64: base64.StdEncoding.EncodeToString(salt),
			CheckpointB64: base64.StdEncoding.EncodeToString(raw), LeafIndex: uint64(i)}
		for _, node := range merklePath(leaves, i) {
			proofs[i].InclusionProofB64 = append(proofs[i].InclusionProofB64, base64.StdEncoding.EncodeToString(node))
		}
	}
	return proofs, trust
}

// merkleSplit is the largest power of two below n, where RFC 6962 splits a
// tree of n leaves.
func merkleSplit(n int) int {
	split := 1
	for split*2 < n {
		split *= 2
	}
	return split
}

func merkleRoot(leaves [][]byte) []byte {
	if len(leaves) == 1 {
		return leaves[0]
	}
	split := merkleSplit(len(leaves))
	return rfc6962.DefaultHasher.HashChildren(merkleRoot(leaves[:split]), merkleRoot(leaves[split:]))
}

// merklePath is the inclusion proof of one leaf, from the leaf up.
func merklePath(leaves [][]byte, index int) [][]byte {
	if len(leaves) == 1 {
		return nil
	}
	split := merkleSplit(len(leaves))
	if index < split {
		return append(merklePath(leaves[:split], index), merkleRoot(leaves[split:]))
	}
	return append(merklePath(leaves[split:], index-split), merkleRoot(leaves[:split]))
}
