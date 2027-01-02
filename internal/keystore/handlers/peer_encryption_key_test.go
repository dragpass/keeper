package handlers

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"strings"
	"testing"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/keytransparency"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// A peer's signing key vouches for one encryption key for as long as it is
// the peer's signing key (docs/protocol.md "An account's two keys").

func assertSecondKeyRefused(t *testing.T, response proto.BaseResponse, what string) {
	t.Helper()
	if response.Success || response.ErrorCode != string(errs.ErrCodePeerKeyChanged) ||
		response.Error != secondEncryptionKeyMessage || response.Data != nil {
		t.Fatalf("%s = %+v, want peer_key_changed without data", what, response)
	}
}

func assertAcceptedEncryptionKey(t *testing.T, pin keychain.PeerKeyPin, signing *crypto.KeyPair, encryptionPEM, what string) {
	t.Helper()
	want := keychain.PeerEncryptionKey{
		SigningFingerprint: crypto.AccountKeyFingerprint([]byte(signing.PublicKey)),
		Fingerprint:        crypto.AccountKeyFingerprint([]byte(encryptionPEM)),
	}
	if pin.EncryptionKey == nil || *pin.EncryptionKey != want {
		t.Fatalf("%s: the pin records %+v, want %+v", what, pin.EncryptionKey, want)
	}
}

func TestAWrapRefusesASecondEncryptionKeyUnderThePinnedSigningKey(t *testing.T) {
	f, wraps := newPeerWraps(t)
	peer, next := newTrustKey(t), newTrustKey(t)
	good := vouchedRecipient(peer.pair, statementPeer)
	second := good
	second.EncryptionPublicKey, second.EncryptionKeySignature = secondEncryptionKey(t, peer.pair, statementPeer)

	// A pin from before the field: the first wrap accepts the key and records it.
	seedPin(t, f.store, archivePinOwner, statementPeer, keychain.PeerKeyPin{
		Fingerprint: peer.fingerprint, State: keychain.PeerKeyPinStateTOFU,
	})
	if response, _ := wraps[0].call(good); !response.Success {
		t.Fatalf("the first wrap: %s (%s)", response.Error, response.ErrorCode)
	}
	assertAcceptedEncryptionKey(t, mustGetPin(t, f.deps, archivePinOwner, statementPeer), peer.pair, good.EncryptionPublicKey, "the first wrap")

	// The batch action names a new, good recipient in front: its pin must not
	// be written either.
	for _, wrap := range wraps {
		before := pinsOf(f.store)
		response, wrapped := wrap.call(second)
		assertSecondKeyRefused(t, response, wrap.name)
		if wrapped != "" {
			t.Fatalf("%s: a refused wrap produced output", wrap.name)
		}
		if !maps.Equal(before, pinsOf(f.store)) {
			t.Fatalf("%s: a refused wrap wrote a pin", wrap.name)
		}
	}
	for _, wrap := range wraps {
		if response, _ := wrap.call(good); !response.Success {
			t.Fatalf("%s with the accepted key after the refusals: %s (%s)", wrap.name, response.Error, response.ErrorCode)
		}
	}

	// A rotation replaces both keys: the new pair is accepted and overwrites
	// the record, and is then as fixed as the first one was.
	rotated := vouchedRecipient(next.pair, statementPeer)
	rotated.RotationStatements = []proto.KeyRotationStatement{
		statementFor(t, peer, next, statementPeer, proto.KeyRotationReasonVoluntary),
	}
	if response, _ := wraps[0].call(rotated); !response.Success {
		t.Fatalf("after a rotation: %s (%s)", response.Error, response.ErrorCode)
	}
	assertAcceptedEncryptionKey(t, mustGetPin(t, f.deps, archivePinOwner, statementPeer), next.pair, rotated.EncryptionPublicKey, "after a rotation")
	afterRotation := vouchedRecipient(next.pair, statementPeer)
	afterRotation.EncryptionPublicKey, afterRotation.EncryptionKeySignature = secondEncryptionKey(t, next.pair, statementPeer)
	for _, wrap := range wraps {
		response, _ := wrap.call(afterRotation)
		assertSecondKeyRefused(t, response, wrap.name+" after a rotation")
	}
}

// The same signing key in another PEM spelling has another fingerprint. A
// "rotation" to it would make the recorded encryption key stop counting, so it
// is refused as an unexplained change, and no second encryption key gets in.
func TestARotationToTheSameKeyDoesNotLiftTheEncryptionKeyComparison(t *testing.T) {
	f, wraps := newPeerWraps(t)
	peer := newTrustKey(t)
	again := respelled(t, peer)
	if response, _ := wraps[0].call(vouchedRecipient(peer.pair, statementPeer)); !response.Success {
		t.Fatalf("the first wrap: %s (%s)", response.Error, response.ErrorCode)
	}
	chain := []proto.KeyRotationStatement{statementFor(t, peer, again, statementPeer, proto.KeyRotationReasonVoluntary)}
	// The fixture makes another encryption key for the other spelling.
	recipient := vouchedRecipient(again.pair, statementPeer)
	if recipient.EncryptionPublicKey == encryptionPublicOf(peer.pair) {
		t.Fatal("the fixture gave both spellings one encryption key")
	}
	recipient.RotationStatements = chain
	before := pinsOf(f.store)
	for _, wrap := range wraps {
		response, wrapped := wrap.call(recipient)
		if response.Success || response.ErrorCode != string(errs.ErrCodePeerKeyChanged) || wrapped != "" {
			t.Fatalf("%s = %+v, want peer_key_changed", wrap.name, response)
		}
		if !maps.Equal(before, pinsOf(f.store)) {
			t.Fatalf("%s: a refused wrap wrote a pin", wrap.name)
		}
	}
	for _, withEncryptionKey := range []bool{false, true} {
		request := proto.PeerKeyChainEvaluateRequest{
			OwnerAccountID: archivePinOwner, AccountID: statementPeer, PublicKey: again.pair.PublicKey, RotationStatements: chain,
		}
		if withEncryptionKey {
			request.EncryptionPublicKey, request.EncryptionKeySignature = recipient.EncryptionPublicKey, recipient.EncryptionKeySignature
		}
		data := evaluateData(t, HandlePeerKeyChainEvaluate(f.deps, request))
		if data.State != string(keychain.PeerKeyPinStateChanged) || data.Advanced || data.EncryptionKeyFingerprint != "" {
			t.Fatalf("evaluate = %+v, want changed", data)
		}
		if !maps.Equal(before, pinsOf(f.store)) {
			t.Fatal("a refused evaluation wrote a pin")
		}
	}
}

// The own account's encryption key comes from the keychain, so a self pin's
// record is neither compared nor written nor cleared.
func TestTheOwnAccountIsExemptFromTheEncryptionKeyComparison(t *testing.T) {
	f, wraps := newPeerWraps(t)
	own := crypto.AccountKeyFingerprint([]byte(f.own.PublicKey))
	for _, recorded := range []*keychain.PeerEncryptionKey{
		nil, {SigningFingerprint: own, Fingerprint: crypto.AccountKeyFingerprint([]byte("another key"))},
	} {
		pin := verifiedPin(own)
		pin.EncryptionKey = recorded
		seedPin(t, f.store, archivePinOwner, archivePinOwner, *pin)
		for _, wrap := range wraps {
			if response, _ := wrap.call(proto.DEKRewrapRecipient{AccountID: archivePinOwner, PublicKey: f.own.PublicKey}); !response.Success {
				t.Fatalf("%s for the own account: %s (%s)", wrap.name, response.Error, response.ErrorCode)
			}
			if got := mustGetPin(t, f.deps, archivePinOwner, archivePinOwner).EncryptionKey; !reflect.DeepEqual(got, recorded) {
				t.Fatalf("%s for the own account: the record is %+v, want %+v", wrap.name, got, recorded)
			}
		}
	}
}

// The owner's account id with a signing key that is not this Keeper's is a
// peer key the server chose, and is held to the same rule.
func TestAForeignKeyUnderTheOwnAccountIsComparedAsAPeer(t *testing.T) {
	f, wraps := newPeerWraps(t)
	good := vouchedRecipient(f.foreign, archivePinOwner)
	if response, _ := wraps[0].call(good); !response.Success {
		t.Fatalf("the first wrap: %s (%s)", response.Error, response.ErrorCode)
	}
	second := good
	second.EncryptionPublicKey, second.EncryptionKeySignature = secondEncryptionKey(t, f.foreign, archivePinOwner)
	for _, wrap := range wraps {
		response, _ := wrap.call(second)
		assertSecondKeyRefused(t, response, wrap.name)
	}
}

func TestTheOrgArchiveKeyIsExemptFromTheEncryptionKeyComparison(t *testing.T) {
	fixture := newWrapFixture(t)
	store := fixture.deps.Store.(*testdouble.MemorySecretStore)
	for range 2 {
		archive := newTrustKey(t)
		response := HandleDEKUnwrapAndRewrapForMany(fixture.deps, proto.DEKUnwrapAndRewrapForManyRequest{
			WrappedForMeB64: fixture.wrapped, WrappingAlg: wrapLabel, OwnerAccountID: pinOwnerA,
			Recipients: []proto.DEKRewrapRecipient{{PublicKey: archive.pair.PublicKey, OrgArchive: true}},
		})
		if !response.Success {
			t.Fatalf("the archive key: %s (%s)", response.Error, response.ErrorCode)
		}
	}
	if pins := pinsOf(store); len(pins) != 0 {
		t.Fatalf("the archive key was pinned: %v", pins)
	}
}

func TestPeerKeyChainEvaluateComparesTheEncryptionKey(t *testing.T) {
	fixture := newWrapFixture(t)
	store := fixture.deps.Store.(*testdouble.MemorySecretStore)
	peer, next := newTrustKey(t), newTrustKey(t)
	good := evaluateRequest(peer, encryptionPublicOf(peer.pair), vouchFor(peer.pair, pinPeer))
	without := evaluateRequest(peer, "", "")

	// Without the fields nothing is recorded, with them the key is.
	evaluateData(t, HandlePeerKeyChainEvaluate(fixture.deps, without))
	if pin := mustGetPin(t, fixture.deps, pinOwnerA, pinPeer); pin.EncryptionKey != nil {
		t.Fatalf("an evaluation without the fields recorded %+v", pin.EncryptionKey)
	}
	evaluateData(t, HandlePeerKeyChainEvaluate(fixture.deps, good))
	assertAcceptedEncryptionKey(t, mustGetPin(t, fixture.deps, pinOwnerA, pinPeer), peer.pair, good.EncryptionPublicKey, "evaluate")

	before := pinsOf(store)
	secondPEM, secondSignature := secondEncryptionKey(t, peer.pair, pinPeer)
	assertSecondKeyRefused(t, HandlePeerKeyChainEvaluate(fixture.deps, evaluateRequest(peer, secondPEM, secondSignature)), "evaluate")
	if !maps.Equal(before, pinsOf(store)) {
		t.Fatal("a refused evaluation wrote a pin")
	}

	// An evaluation without the fields and a human comparison carry the record.
	evaluateData(t, HandlePeerKeyChainEvaluate(fixture.deps, without))
	if response := HandlePeerKeyPinVerify(fixture.deps, proto.PeerKeyPinVerifyRequest{
		OwnerAccountID: pinOwnerA, AccountID: pinPeer, Fingerprint: peer.fingerprint, PublicKey: peer.pair.PublicKey,
	}); !response.Success {
		t.Fatal(response.Error)
	}
	assertAcceptedEncryptionKey(t, mustGetPin(t, fixture.deps, pinOwnerA, pinPeer), peer.pair, good.EncryptionPublicKey, "carried")

	// A rotation evaluated without the fields keeps the old record, which no
	// longer counts: the next wrap accepts the new key and overwrites it.
	rotation := evaluateRequest(next, "", "")
	rotation.RotationStatements = []proto.KeyRotationStatement{statementFor(t, peer, next, pinPeer, proto.KeyRotationReasonVoluntary)}
	evaluateData(t, HandlePeerKeyChainEvaluate(fixture.deps, rotation))
	pin := mustGetPin(t, fixture.deps, pinOwnerA, pinPeer)
	assertAcceptedEncryptionKey(t, pin, peer.pair, good.EncryptionPublicKey, "after a rotation")
	if accepted, ok := pin.AcceptedEncryptionKey(); ok {
		t.Fatalf("the record of the replaced signing key still counts: %s", accepted)
	}
	if response := wrapTo(fixture.deps, fixture.wrapped, next, nil); !response.Success {
		t.Fatalf("the wrap after the rotation: %s (%s)", response.Error, response.ErrorCode)
	}
	assertAcceptedEncryptionKey(t, mustGetPin(t, fixture.deps, pinOwnerA, pinPeer), next.pair, encryptionPublicOf(next.pair), "the wrap after the rotation")
}

// ─── the log proof of the encryption key ────────────────────────────────

// provenPin is the pin of an account whose two keys the log proved.
func provenPin(owner, account string, signing *crypto.KeyPair) keychain.PeerKeyPin {
	signingFingerprint := crypto.AccountKeyFingerprint([]byte(signing.PublicKey))
	encryptionFingerprint := crypto.AccountKeyFingerprint([]byte(encryptionPublicOf(signing)))
	return keychain.PeerKeyPin{
		Fingerprint: signingFingerprint, State: keychain.PeerKeyPinStateTOFU,
		KeyTransparency: &keychain.PeerKeyTransparency{
			OwnerAccountID: owner, AccountID: account, Fingerprint: signingFingerprint,
			Source: keytransparency.StatementAccountKeyEnrollment, VerifiedAt: 1700000000,
		},
		EncryptionKey: &keychain.PeerEncryptionKey{SigningFingerprint: signingFingerprint, Fingerprint: encryptionFingerprint},
		EncryptionKeyTransparency: &keychain.PeerEncryptionKeyTransparency{
			OwnerAccountID: owner, AccountID: account,
			SigningFingerprint: signingFingerprint, Fingerprint: encryptionFingerprint, VerifiedAt: 1700000000,
		},
	}
}

// signingProvenPin is the pin a log proof of the signing key alone leaves.
func signingProvenPin(owner, account string, signing *crypto.KeyPair, source string) keychain.PeerKeyPin {
	pin := provenPin(owner, account, signing)
	pin.KeyTransparency.Source = source
	pin.EncryptionKey, pin.EncryptionKeyTransparency = nil, nil
	return pin
}

func checkpointOf(t *testing.T, store keychain.SecretStore) string {
	t.Helper()
	value, err := store.Get(config.Service, config.KeyTransparencyAnchorAccount)
	if err != nil && !errors.Is(err, keychain.ErrSecretNotFound) {
		t.Fatal(err)
	}
	return value
}

// Every wrap to a peer asks for the proof, takes only the one for exactly this
// account, signing key, encryption key and label, and asks no second time. The
// wrong proofs are all valid proofs of leaves of the same log.
func TestAWrapNeedsTheLogProofOfTheEncryptionKey(t *testing.T) {
	f, wraps := newPeerWraps(t)
	peer, other := newTrustKey(t), newTrustKey(t)
	secondPEM, secondSignature := secondEncryptionKey(t, peer.pair, statementPeer)
	signature, err := base64.StdEncoding.DecodeString(vouchFor(peer.pair, statementPeer))
	if err != nil {
		t.Fatal(err)
	}
	otherLabel, err := keytransparency.EncodeAccountEncryptionKeyStatement(statementPeer, peer.fingerprint,
		crypto.AccountKeyFingerprint([]byte(encryptionPublicOf(peer.pair))), "another-label", []byte(peer.pair.PublicKey), signature)
	if err != nil {
		t.Fatal(err)
	}
	proofs, trust := signedAccountEvidence(t,
		encryptionKeyStatementFor(t, peer.pair, statementPeer),
		encryptionKeyStatementFor(t, peer.pair, statementFirst),
		encryptionKeyStatementFor(t, other.pair, statementPeer),
		encryptionKeyStatementOf(t, peer.pair, statementPeer, secondPEM, secondSignature),
		otherLabel,
		enrollmentStatementFor(t, peer, statementPeer),
	)
	forged := proofs[0]
	forged.LeafIndex = 1
	f.deps.KeyTransparency = keytransparency.Gate{Trust: trust}

	for _, source := range []string{keytransparency.StatementAccountKeyEnrollment, keytransparency.StatementMLSLeafBinding} {
		for _, wrap := range wraps {
			seedPin(t, f.store, archivePinOwner, statementFirst, provenPin(archivePinOwner, statementFirst, f.first))
			seedPin(t, f.store, archivePinOwner, statementPeer, signingProvenPin(archivePinOwner, statementPeer, peer.pair, source))
			recipient := vouchedRecipient(peer.pair, statementPeer)
			for name, evidence := range map[string]*proto.KeyTransparencyEvidence{
				"no proof":                          nil,
				"a proof for another account":       &proofs[1],
				"a proof for another signing key":   &proofs[2],
				"a proof for another key":           &proofs[3],
				"a proof for another label":         &proofs[4],
				"the enrollment proof":              &proofs[5],
				"a proof for another leaf position": &forged,
			} {
				recipient.EncryptionKeyEvidence = evidence
				before, checkpoint := pinsOf(f.store), checkpointOf(t, f.store)
				response, wrapped := wrap.call(recipient)
				if response.Success || response.ErrorCode != string(errs.ErrCodeKeyTransparencyUnverified) || response.Data != nil || wrapped != "" {
					t.Fatalf("%s with %s (%s) = %+v, want key_transparency_unverified", wrap.name, name, source, response)
				}
				if !maps.Equal(before, pinsOf(f.store)) {
					t.Fatalf("%s with %s: a refused wrap wrote a pin", wrap.name, name)
				}
				if checkpointOf(t, f.store) != checkpoint {
					t.Fatalf("%s with %s: a refused proof moved the checkpoint", wrap.name, name)
				}
			}

			recipient.EncryptionKeyEvidence = &proofs[0]
			if response, _ := wrap.call(recipient); !response.Success {
				t.Fatalf("%s with the proof (%s): %s (%s)", wrap.name, source, response.Error, response.ErrorCode)
			}
			if pin := mustGetPin(t, f.deps, archivePinOwner, statementPeer); !pin.EncryptionKeyTransparencyVerified(archivePinOwner, statementPeer) ||
				pin.KeyTransparency.Source != source {
				t.Fatalf("%s: pin = %+v", wrap.name, pin)
			}
			recipient.EncryptionKeyEvidence = nil
			if response, _ := wrap.call(recipient); !response.Success {
				t.Fatalf("%s, the proof already recorded: %s (%s)", wrap.name, response.Error, response.ErrorCode)
			}
		}
	}
}

// A proof under a checkpoint that does not extend the accepted one is a fork,
// and the accepted checkpoint stays.
func TestAnEncryptionKeyProofUnderAnotherHistoryIsAFork(t *testing.T) {
	peer := newTrustKey(t)
	statement := encryptionKeyStatementFor(t, peer.pair, pinPeer)
	enrollment := enrollmentStatementFor(t, peer, pinPeer)
	_, trust := signedAccountEvidence(t, statement)
	anchored, _ := signedAccountEvidence(t, statement, enrollment)
	older, _ := signedAccountEvidence(t, statement)
	sameSize, _ := signedAccountEvidence(t, enrollment, statement)
	larger, _ := signedAccountEvidence(t, statement, enrollment, enrollment)

	fixture := newWrapFixture(t)
	fixture.deps.KeyTransparency = keytransparency.Gate{Trust: trust}
	if response := wrapWithProofs(fixture.deps, fixture.wrapped, peer, &anchored[1], &anchored[0]); !response.Success {
		t.Fatalf("the first proofs: %s (%s)", response.Error, response.ErrorCode)
	}
	seedPin(t, fixture.deps.Store, pinOwnerA, pinPeer, signingProvenPin(pinOwnerA, pinPeer, peer.pair, keytransparency.StatementAccountKeyEnrollment))
	before, checkpoint := mustGetPin(t, fixture.deps, pinOwnerA, pinPeer), checkpointOf(t, fixture.deps.Store)
	for name, evidence := range map[string]proto.KeyTransparencyEvidence{
		"a smaller tree": older[0], "another tree of the same size": sameSize[1], "a larger tree without a consistency proof": larger[0],
	} {
		response := wrapWithProofs(fixture.deps, fixture.wrapped, peer, nil, &evidence)
		if response.Success || response.ErrorCode != string(errs.ErrCodeKeyTransparencyFork) {
			t.Errorf("%s = %+v, want key_transparency_fork", name, response)
		}
		if after := mustGetPin(t, fixture.deps, pinOwnerA, pinPeer); !reflect.DeepEqual(after, before) || checkpointOf(t, fixture.deps.Store) != checkpoint {
			t.Errorf("%s changed the pin or the checkpoint", name)
		}
	}
}

// A trust file that is unusable now refuses what would need a new proof and
// nothing that was proven before, as for the signing key.
func TestAnUnusableTrustFileRefusesOnlyAnUnprovenEncryptionKey(t *testing.T) {
	peer := newTrustKey(t)
	proofs, _ := signedAccountEvidence(t, encryptionKeyStatementFor(t, peer.pair, pinPeer))
	fixture := newWrapFixture(t)
	fixture.deps.KeyTransparency = invalidGate()

	seedPin(t, fixture.deps.Store, pinOwnerA, pinPeer, signingProvenPin(pinOwnerA, pinPeer, peer.pair, keytransparency.StatementAccountKeyEnrollment))
	before := mustGetPin(t, fixture.deps, pinOwnerA, pinPeer)
	for name, evidence := range map[string]*proto.KeyTransparencyEvidence{"no proof": nil, "a proof": &proofs[0]} {
		response := wrapWithProofs(fixture.deps, fixture.wrapped, peer, nil, evidence)
		if response.Success || response.ErrorCode != string(errs.ErrCodeKeyTransparencyTrustInvalid) {
			t.Fatalf("%s = %+v, want key_transparency_trust_invalid", name, response)
		}
		if after := mustGetPin(t, fixture.deps, pinOwnerA, pinPeer); !reflect.DeepEqual(after, before) {
			t.Fatalf("%s: the refusal changed the pin", name)
		}
	}

	seedPin(t, fixture.deps.Store, pinOwnerA, pinPeer, provenPin(pinOwnerA, pinPeer, peer.pair))
	if response := wrapTo(fixture.deps, fixture.wrapped, peer, nil); !response.Success {
		t.Fatalf("a proven pair: %s (%s)", response.Error, response.ErrorCode)
	}
	if pin := mustGetPin(t, fixture.deps, pinOwnerA, pinPeer); !pin.EncryptionKeyTransparencyVerified(pinOwnerA, pinPeer) {
		t.Fatal("the recorded proof was dropped")
	}
}

// A recorded proof of the pair outlives a change of the trust configuration,
// as the signing key's does for a wrap. require_transparency proves the
// signing key again under the new one and takes the recorded proof of the pair.
func TestAnEncryptionKeyProofOutlivesATrustConfigurationChange(t *testing.T) {
	peer := newTrustKey(t)
	proofs, trust := signedAccountEvidence(t, enrollmentStatementFor(t, peer, pinPeer), encryptionKeyStatementFor(t, peer.pair, pinPeer))
	fixture := newWrapFixture(t)
	fixture.deps.KeyTransparency = keytransparency.Gate{Trust: trust}
	if response := wrapWithProofs(fixture.deps, fixture.wrapped, peer, &proofs[0], &proofs[1]); !response.Success {
		t.Fatalf("the first wrap: %s (%s)", response.Error, response.ErrorCode)
	}
	changed := *trust
	changed.ConfigDigest = "another-test-trust-config"
	fixture.deps.KeyTransparency = keytransparency.Gate{Trust: &changed}
	if response := wrapTo(fixture.deps, fixture.wrapped, peer, nil); !response.Success {
		t.Fatalf("a wrap under the changed configuration: %s (%s)", response.Error, response.ErrorCode)
	}
	request := evaluateRequest(peer, encryptionPublicOf(peer.pair), vouchFor(peer.pair, pinPeer))
	request.RequireTransparency = true
	assertRefused(t, HandlePeerKeyChainEvaluate(fixture.deps, request), errs.ErrCodeKeyTransparencyUnverified, "the signing key without a new proof")
	request.EnrollmentEvidence = &proofs[0]
	if data := evaluateData(t, HandlePeerKeyChainEvaluate(fixture.deps, request)); !data.TransparencyVerified {
		t.Fatalf("evaluate = %+v", data)
	}
}

// A second encryption key is refused as one before its proof is looked at,
// however valid that is.
func TestASecondEncryptionKeyIsRefusedWithAValidProof(t *testing.T) {
	peer := newTrustKey(t)
	secondPEM, secondSignature := secondEncryptionKey(t, peer.pair, pinPeer)
	proofs, trust := signedAccountEvidence(t, encryptionKeyStatementOf(t, peer.pair, pinPeer, secondPEM, secondSignature))
	fixture := newWrapFixture(t)
	fixture.deps.KeyTransparency = keytransparency.Gate{Trust: trust}
	seedPin(t, fixture.deps.Store, pinOwnerA, pinPeer, provenPin(pinOwnerA, pinPeer, peer.pair))
	before := fixture.deps.Store.(*testdouble.MemorySecretStore).Snapshot()
	request := evaluateRequest(peer, secondPEM, secondSignature)
	request.EncryptionKeyEvidence = &proofs[0]
	assertSecondKeyRefused(t, HandlePeerKeyChainEvaluate(fixture.deps, request), "evaluate")
	assertSecondKeyRefused(t, HandleDEKRewrapForMember(fixture.deps, proto.DEKRewrapForMemberRequest{
		WrappedForMeB64: fixture.wrapped, WrappingAlg: wrapLabel, OwnerAccountID: pinOwnerA, OtherAccountID: pinPeer, OtherPublicKey: peer.pair.PublicKey,
		OtherEncryptionPublicKey: secondPEM, OtherEncryptionKeySignature: secondSignature, EncryptionKeyEvidence: &proofs[0],
	}), "dek_rewrap_for_member")
	after := fixture.deps.Store.(*testdouble.MemorySecretStore).Snapshot()
	delete(before, config.Service+"|"+config.PeerKeyOwnerAccount)
	delete(after, config.Service+"|"+config.PeerKeyOwnerAccount)
	if !maps.Equal(before, after) {
		t.Fatal("a refusal wrote a pin or a checkpoint")
	}
}

// One recipient without a proof refuses the batch: no pin is written for the
// ones that had theirs, while the checkpoint they verified under stays.
func TestOneUnprovenEncryptionKeyRefusesTheWholeBatch(t *testing.T) {
	first, second := newTrustKey(t), newTrustKey(t)
	proofs, trust := signedAccountEvidence(t,
		enrollmentStatementFor(t, first, pinPeer), encryptionKeyStatementFor(t, first.pair, pinPeer),
		enrollmentStatementFor(t, second, pinPeer2), encryptionKeyStatementFor(t, second.pair, pinPeer2),
	)
	fixture := newWrapFixture(t)
	store := fixture.deps.Store.(*testdouble.MemorySecretStore)
	fixture.deps.KeyTransparency = keytransparency.Gate{Trust: trust}
	one, two := vouchedRecipient(first.pair, pinPeer), vouchedRecipient(second.pair, pinPeer2)
	one.EnrollmentEvidence, one.EncryptionKeyEvidence = &proofs[0], &proofs[1]
	two.EnrollmentEvidence = &proofs[2]
	wrap := func(recipients ...proto.DEKRewrapRecipient) proto.BaseResponse {
		return HandleDEKUnwrapAndRewrapForMany(fixture.deps, proto.DEKUnwrapAndRewrapForManyRequest{
			WrappedForMeB64: fixture.wrapped, WrappingAlg: wrapLabel, OwnerAccountID: pinOwnerA, Recipients: recipients,
		})
	}
	// The first recipient's proofs are good: on its own it is wrapped to, so
	// the batch below is refused at the second one.
	alone := newWrapFixture(t)
	alone.deps.KeyTransparency = keytransparency.Gate{Trust: trust}
	if response := HandleDEKUnwrapAndRewrapForMany(alone.deps, proto.DEKUnwrapAndRewrapForManyRequest{
		WrappedForMeB64: alone.wrapped, WrappingAlg: wrapLabel, OwnerAccountID: pinOwnerA, Recipients: []proto.DEKRewrapRecipient{one},
	}); !response.Success {
		t.Fatalf("the first recipient alone: %s (%s)", response.Error, response.ErrorCode)
	}
	refused := wrap(one, two)
	if refused.Success || refused.ErrorCode != string(errs.ErrCodeKeyTransparencyUnverified) || refused.Data != nil {
		t.Fatalf("batch = %+v, want key_transparency_unverified", refused)
	}
	if pins := pinsOf(store); len(pins) != 0 {
		t.Fatalf("a refused batch wrote pins: %v", pins)
	}
	if checkpointOf(t, store) == "" {
		t.Fatal("the checkpoint of the verified proofs was not kept")
	}
	two.EncryptionKeyEvidence = &proofs[3]
	if response := wrap(one, two); !response.Success {
		t.Fatalf("batch with every proof: %s (%s)", response.Error, response.ErrorCode)
	}
	one.EnrollmentEvidence, one.EncryptionKeyEvidence, two.EnrollmentEvidence, two.EncryptionKeyEvidence = nil, nil, nil, nil
	if response := wrap(one, two); !response.Success {
		t.Fatalf("batch of proven pairs: %s (%s)", response.Error, response.ErrorCode)
	}
}

// The evaluation asks for the same proof under the same condition, and a wrap
// after it needs none.
func TestPeerKeyChainEvaluateNeedsTheLogProofOfTheEncryptionKey(t *testing.T) {
	peer := newTrustKey(t)
	proofs, trust := signedAccountEvidence(t, enrollmentStatementFor(t, peer, pinPeer), encryptionKeyStatementFor(t, peer.pair, pinPeer))
	for _, requireTransparency := range []bool{false, true} {
		fixture := newWrapFixture(t)
		store := fixture.deps.Store.(*testdouble.MemorySecretStore)
		fixture.deps.KeyTransparency = keytransparency.Gate{Trust: trust}
		request := evaluateRequest(peer, encryptionPublicOf(peer.pair), vouchFor(peer.pair, pinPeer))
		request.RequireTransparency = requireTransparency
		request.EnrollmentEvidence = &proofs[0]
		assertRefused(t, HandlePeerKeyChainEvaluate(fixture.deps, request), errs.ErrCodeKeyTransparencyUnverified, "evaluate without the proof")
		if pins := pinsOf(store); len(pins) != 0 {
			t.Fatalf("a refused evaluation wrote a pin: %v", pins)
		}

		request.EncryptionKeyEvidence = &proofs[1]
		data := evaluateData(t, HandlePeerKeyChainEvaluate(fixture.deps, request))
		if data.EncryptionKeyFingerprint != crypto.AccountKeyFingerprint([]byte(encryptionPublicOf(peer.pair))) || data.TransparencyVerified != requireTransparency {
			t.Fatalf("evaluate = %+v", data)
		}
		if response := wrapTo(fixture.deps, fixture.wrapped, peer, nil); !response.Success {
			t.Fatalf("the wrap after it: %s (%s)", response.Error, response.ErrorCode)
		}
		// Without the encryption fields the record is carried.
		evaluateData(t, HandlePeerKeyChainEvaluate(fixture.deps, evaluateRequest(peer, "", "")))
		if pin := mustGetPin(t, fixture.deps, pinOwnerA, pinPeer); !pin.EncryptionKeyTransparencyVerified(pinOwnerA, pinPeer) {
			t.Fatalf("the proof was not carried: %+v", pin)
		}
	}
}

// Without a trust file nothing is asked. A record for exactly this pair is
// kept for the day there is one again, and any other is dropped.
func TestWithoutATrustFileOnlyAMatchingEncryptionKeyProofIsKept(t *testing.T) {
	peer := newTrustKey(t)
	matching := provenPin(pinOwnerA, pinPeer, peer.pair)
	stale := signingProvenPin(pinOwnerA, pinPeer, peer.pair, keytransparency.StatementAccountKeyEnrollment)
	stale.EncryptionKeyTransparency = &keychain.PeerEncryptionKeyTransparency{
		OwnerAccountID: pinOwnerA, AccountID: pinPeer, SigningFingerprint: peer.fingerprint,
		Fingerprint: crypto.AccountKeyFingerprint([]byte("another key")), VerifiedAt: 1700000000,
	}
	for _, tc := range []struct {
		name string
		pin  keychain.PeerKeyPin
		want *keychain.PeerEncryptionKeyTransparency
	}{{"matching", matching, matching.EncryptionKeyTransparency}, {"another pair", stale, nil}} {
		fixture := newWrapFixture(t)
		seedPin(t, fixture.deps.Store, pinOwnerA, pinPeer, tc.pin)
		if response := wrapTo(fixture.deps, fixture.wrapped, peer, nil); !response.Success {
			t.Fatalf("%s: %s (%s)", tc.name, response.Error, response.ErrorCode)
		}
		if got := mustGetPin(t, fixture.deps, pinOwnerA, pinPeer).EncryptionKeyTransparency; !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("%s: the record is %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// The client fetches a proof on this flag, so both answers always carry it.
func TestPinGetAndListReportTheEncryptionKeyProof(t *testing.T) {
	deps, _, store := newTestDeps(t)
	proven, unproven := newTrustKey(t), newTrustKey(t)
	seedPin(t, store, pinOwnerA, pinPeer, provenPin(pinOwnerA, pinPeer, proven.pair))
	seedPin(t, store, pinOwnerA, pinPeer2, signingProvenPin(pinOwnerA, pinPeer2, unproven.pair, keytransparency.StatementMLSLeafBinding))
	want := map[string]bool{pinPeer: true, pinPeer2: false}
	check := func(what string, info proto.PeerKeyPinInfo) {
		t.Helper()
		encoded, err := json.Marshal(info)
		if err != nil {
			t.Fatal(err)
		}
		if info.EncryptionKeyTransparencyVerified != want[info.AccountID] || !info.KeyTransparencyVerified ||
			!strings.Contains(string(encoded), `"encryption_key_transparency_verified":`) {
			t.Errorf("%s = %s", what, encoded)
		}
	}
	for account := range want {
		response := HandlePeerKeyPinGet(deps, proto.PeerKeyPinGetRequest{OwnerAccountID: pinOwnerA, AccountID: account})
		if !response.Success {
			t.Fatal(response.Error)
		}
		check("get", *response.Data.(proto.PeerKeyPinGetResponseData).Pin)
	}
	listed := HandlePeerKeyPinList(deps, proto.PeerKeyPinListRequest{OwnerAccountID: pinOwnerA})
	pins := listed.Data.(proto.PeerKeyPinListResponseData).Pins
	if len(pins) != len(want) {
		t.Fatalf("listed %d pins", len(pins))
	}
	for _, pin := range pins {
		check("list", pin)
	}
}
