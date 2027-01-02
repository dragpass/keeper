package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dragpass/keeper/config"
	keepercrypto "github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
	"github.com/dragpass/keeper/internal/keystore/errs"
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

// A leaf this Keeper declared is recognized by the statement it recorded when
// it declared it, so the recorded and the logged text have to be one form.
func TestKeyTransparencyMonitorKnowsItsOwnLeafBinding(t *testing.T) {
	deps, _, store := newTestDeps(t)
	accountPEM, _ := seedActiveKeypairForRotateTest(t, store)
	decl := enrollLeaf(t, deps, leafDeclareRequest(proto.MLSLeafReasonEnroll))
	statement, err := keytransparency.EncodeMLSLeafBindingStatement(decl, accountPEM)
	if err != nil {
		t.Fatal(err)
	}
	evidence, trust := signedStatementEvidence(t, statement)
	deps.KeyTransparency = keytransparency.Gate{Trust: trust}
	response := HandleKeyTransparencyMonitor(deps, proto.KeyTransparencyMonitorRequest{
		AccountID: decl.AccountID,
		Events: []proto.KeyTransparencyMonitorEventRequest{{
			EventID: "00000000-0000-4000-8000-000000000002", SourceType: keytransparency.StatementMLSLeafBinding, Evidence: evidence,
		}},
	})
	if !response.Success {
		t.Fatalf("monitor failed: %s (%s)", response.Error, response.ErrorCode)
	}
	event := response.Data.(proto.KeyTransparencyMonitorResponse).Events[0]
	if event.SourceType != keytransparency.StatementMLSLeafBinding || event.DeviceID != decl.DeviceID ||
		event.Fingerprint != decl.SignatureKeyFingerprint || event.Reason != decl.Reason || !event.KnownOnThisDevice {
		t.Fatalf("unexpected leaf verdict: %+v", event)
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

// monitorEvents runs the monitor over statements of one account and returns
// its results in the same order.
func monitorEvents(t *testing.T, deps Deps, accountID string, statements ...[]byte) []proto.KeyTransparencyMonitorEventResult {
	t.Helper()
	response := monitorResponse(t, deps, accountID, statements...)
	if !response.Success {
		t.Fatalf("monitor failed: %s (%s)", response.Error, response.ErrorCode)
	}
	return response.Data.(proto.KeyTransparencyMonitorResponse).Events
}

func monitorResponse(t *testing.T, deps Deps, accountID string, statements ...[]byte) proto.BaseResponse {
	t.Helper()
	proofs, trust := signedAccountEvidence(t, statements...)
	deps.KeyTransparency = keytransparency.Gate{Trust: trust}
	// Each call is a log of its own, so the checkpoint of an earlier one goes.
	if err := deps.Store.Delete(config.Service, config.KeyTransparencyAnchorAccount); err != nil && !errors.Is(err, keychain.ErrSecretNotFound) {
		t.Fatal(err)
	}
	request := proto.KeyTransparencyMonitorRequest{AccountID: accountID}
	for i, proof := range proofs {
		request.Events = append(request.Events, proto.KeyTransparencyMonitorEventRequest{
			EventID:    fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1),
			SourceType: strings.Split(string(statements[i]), "|")[2], Evidence: proof,
		})
	}
	return HandleKeyTransparencyMonitor(deps, request)
}

// generatedStatement is the log's record of a pair Keeper answered with.
func generatedStatement(t *testing.T, accountID, signingPEM, encryptionPEM, signatureB64 string) []byte {
	t.Helper()
	return encryptionKeyStatementOf(t, &keepercrypto.KeyPair{PublicKey: signingPEM}, accountID, encryptionPEM, signatureB64)
}

func assertEncryptionKeyEvent(t *testing.T, got proto.KeyTransparencyMonitorEventResult, encryptionPEM string, known bool, what string) {
	t.Helper()
	want := proto.KeyTransparencyMonitorEventResult{
		EventID: got.EventID, SourceType: keytransparency.StatementAccountEncryptionKey,
		Fingerprint: keepercrypto.AccountKeyFingerprint([]byte(encryptionPEM)), Reason: "enroll", KnownOnThisDevice: known,
	}
	if got != want {
		t.Fatalf("%s: %+v, want %+v", what, got, want)
	}
}

// Signup and rotation leave this device knowing both encryption keys and its
// own enrollment, also once the enrolled key has been replaced. A second
// encryption key validly signed by the own active key is not known, and the
// answer names that key.
func TestKeyTransparencyMonitorKnowsTheEncryptionKeysThisDeviceMade(t *testing.T) {
	deps, store, signup := stagedSignup(t)
	signupStatement := generatedStatement(t, signup.AccountID, signup.PublicKey, signup.EncryptionPublicKey, signup.EncryptionKeySignature)
	assertEncryptionKeyEvent(t, monitorEvents(t, deps, signup.AccountID, signupStatement)[0], signup.EncryptionPublicKey, false, "a signup the server has not accepted")
	if accepted, _, err := keychain.AcceptSessionCode(store, openAnySessionCode); err != nil || accepted != keychain.SessionCodeAcceptedSignup {
		t.Fatalf("accept: %q %v", accepted, err)
	}
	assertEncryptionKeyEvent(t, monitorEvents(t, deps, signup.AccountID, signupStatement)[0], signup.EncryptionPublicKey, true, "the own signup")

	enrollmentSignature, err := base64.StdEncoding.DecodeString(signup.EnrollmentSignature)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := keytransparency.EncodeAccountKeyEnrollmentStatement(signup.AccountID,
		keepercrypto.AccountKeyFingerprint([]byte(signup.PublicKey)), []byte(signup.PublicKey), enrollmentSignature)
	if err != nil {
		t.Fatal(err)
	}

	prepared := HandleRotateUserKeypairPrepare(deps, proto.RotateUserKeypairPrepareRequest{
		AccountID: signup.AccountID, Reason: proto.KeyRotationReasonVoluntary, RotatedAt: 1758240000,
		ChallengeToken: "c", ServerSignature: "s",
	})
	if !prepared.Success {
		t.Fatal(prepared.Error)
	}
	rotated := prepared.Data.(proto.RotateUserKeypairPrepareResponseData)
	if promoted := HandleRotateUserKeypairPromote(deps, proto.RotateUserKeypairPromoteRequest{
		ConfirmationToken:     "done",
		ConfirmationPayload:   futureRotateConfirmationPayloadForTest(t, "done", rotated.NewPublicKey),
		ConfirmationSignature: "any",
	}); !promoted.Success {
		t.Fatal(promoted.Error)
	}
	active := &keepercrypto.KeyPair{PublicKey: rotated.NewPublicKey}
	if active.PrivateKey, err = keychain.GetSigningPrivateKeyForUse(store); err != nil {
		t.Fatal(err)
	}
	secondPEM, secondSignature := secondEncryptionKey(t, active, signup.AccountID)
	events := monitorEvents(t, deps, signup.AccountID, enrollment, signupStatement,
		generatedStatement(t, signup.AccountID, rotated.NewPublicKey, rotated.NewEncryptionPublicKey, rotated.NewEncryptionKeySignature),
		encryptionKeyStatementOf(t, active, signup.AccountID, secondPEM, secondSignature))
	if !events[0].KnownOnThisDevice {
		t.Fatalf("the own enrollment after a rotation: %+v", events[0])
	}
	assertEncryptionKeyEvent(t, events[1], signup.EncryptionPublicKey, true, "the own signup after a rotation")
	assertEncryptionKeyEvent(t, events[2], rotated.NewEncryptionPublicKey, true, "the own rotation")
	assertEncryptionKeyEvent(t, events[3], secondPEM, false, "a second encryption key under the own active signing key")

	// Another account's events are not this device's because the key is.
	foreign := newTrustKey(t)
	events = monitorEvents(t, deps, pinPeer, enrollmentStatementFor(t, foreign, pinPeer), encryptionKeyStatementFor(t, foreign.pair, pinPeer))
	if events[0].KnownOnThisDevice || events[1].KnownOnThisDevice {
		t.Fatalf("events of keys this device never held: %+v", events)
	}
}

func TestKeyTransparencyMonitorKnowsTheEncryptionKeyOfItsOwnRecovery(t *testing.T) {
	stage := newRecoveryStage(t, true)
	data := stage.prepare(t)
	if response := saveSessionCode(stage.deps, serverSessionCode(t, data.NewEncryptionPublicKey, stageNewSession)); !response.Success {
		t.Fatal(response.Error)
	}
	events := monitorEvents(t, stage.deps, statementAccount,
		generatedStatement(t, statementAccount, data.NewPublicKey, data.NewEncryptionPublicKey, data.NewEncryptionKeySignature))
	assertEncryptionKeyEvent(t, events[0], data.NewEncryptionPublicKey, true, "the own recovery")
}

// A generation record that cannot be read is no answer, for either kind that
// consults it.
func TestKeyTransparencyMonitorRefusesAMalformedGenerationRecord(t *testing.T) {
	deps, _, store := newTestDeps(t)
	peer := newTrustKey(t)
	statements := map[string][]byte{
		"the encryption key": encryptionKeyStatementFor(t, peer.pair, pinPeer), "the enrollment": enrollmentStatementFor(t, peer, pinPeer),
	}
	for name, statement := range statements {
		if event := monitorEvents(t, deps, pinPeer, statement)[0]; event.KnownOnThisDevice {
			t.Fatalf("%s without a record: %+v", name, event)
		}
	}
	if err := store.Set(config.Service, keychain.AccountKeyGenerationAccount(pinPeer, peer.fingerprint), `{"v":1}`); err != nil {
		t.Fatal(err)
	}
	for name, statement := range statements {
		assertRefused(t, monitorResponse(t, deps, pinPeer, statement), errs.ErrCodeStorageFailure, name)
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
