// peer_key_kt_verified_test.go — "pinned" and "proven by the log" are two
// facts, and the wrap path asks for the second (docs/protocol.md, "First peer
// pin with Key Transparency").
//
// With a trust file configured, a pin that no verified log proof stands behind
// (a Welcome tree leaf, an admin key from an org removal statement, a pin
// written before the record existed, a human verification) must not be
// wrapped to on the strength of the pin alone. Each test seeds one such pin and
// checks that the wrap and the evaluation ask for the enrollment proof, accept
// a valid one, remember it across a restart, and bind it to exactly the
// owner, account and key it covered.

package handlers

import (
	"encoding/base64"
	"reflect"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/keytransparency"
	"github.com/dragpass/keeper/internal/keystore/mls"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

func enrollmentEvidenceFor(t *testing.T, peer trustKey, accountID string) (proto.KeyTransparencyEvidence, *keytransparency.Trust) {
	t.Helper()
	return signedStatementEvidence(t, enrollmentStatementFor(t, peer, accountID))
}

func seedPin(t *testing.T, store keychain.SecretStore, owner, account string, pin keychain.PeerKeyPin) {
	t.Helper()
	if pin.FirstSeenAt == 0 {
		pin.FirstSeenAt, pin.LastSeenAt = 1700000000, 1700000000
	}
	if err := keychain.SavePeerKeyPin(store, owner, account, pin); err != nil {
		t.Fatal(err)
	}
}

// enrollmentStatementFor and encryptionKeyStatementFor are the leaves the
// server logs at an account's signup.
func enrollmentStatementFor(t *testing.T, peer trustKey, accountID string) []byte {
	t.Helper()
	statement, err := keytransparency.EncodeAccountKeyEnrollmentStatement(
		accountID, peer.fingerprint, []byte(peer.pair.PublicKey), mustSignEnrollment(t, peer, accountID),
	)
	if err != nil {
		t.Fatal(err)
	}
	return statement
}

func encryptionKeyStatementFor(t *testing.T, signing *crypto.KeyPair, accountID string) []byte {
	t.Helper()
	return encryptionKeyStatementOf(t, signing, accountID, encryptionPublicOf(signing), vouchFor(signing, accountID))
}

func encryptionKeyStatementOf(t *testing.T, signing *crypto.KeyPair, accountID, encryptionPEM, signatureB64 string) []byte {
	t.Helper()
	signature, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		t.Fatal(err)
	}
	statement, err := keytransparency.EncodeAccountEncryptionKeyStatement(accountID,
		crypto.AccountKeyFingerprint([]byte(signing.PublicKey)), crypto.AccountKeyFingerprint([]byte(encryptionPEM)),
		string(crypto.AccountEncryptionKey.Algorithm()), []byte(signing.PublicKey), signature)
	if err != nil {
		t.Fatal(err)
	}
	return statement
}

// wrapTo carries no proof of the peer's encryption key.
func wrapTo(deps Deps, wrapped string, peer trustKey, evidence *proto.KeyTransparencyEvidence) proto.BaseResponse {
	return wrapWithProofs(deps, wrapped, peer, evidence, nil)
}

func wrapWithProofs(deps Deps, wrapped string, peer trustKey, enrollment, encryptionKey *proto.KeyTransparencyEvidence) proto.BaseResponse {
	return HandleDEKRewrapForMember(deps, proto.DEKRewrapForMemberRequest{
		WrappedForMeB64:             wrapped,
		WrappingAlg:                 wrapLabel,
		OtherPublicKey:              peer.pair.PublicKey,
		OtherEncryptionPublicKey:    encryptionPublicOf(peer.pair),
		OtherEncryptionKeySignature: vouchFor(peer.pair, pinPeer),
		OwnerAccountID:              pinOwnerA,
		OtherAccountID:              pinPeer,
		EnrollmentEvidence:          enrollment,
		EncryptionKeyEvidence:       encryptionKey,
	})
}

func TestWrapToAPinNoProofStandsBehindRequiresTheEnrollmentProof(t *testing.T) {
	peer := newTrustKey(t)
	proofs, trust := signedAccountEvidence(t, enrollmentStatementFor(t, peer, pinPeer), encryptionKeyStatementFor(t, peer.pair, pinPeer))
	fixture := newWrapFixture(t)
	fixture.deps.KeyTransparency = keytransparency.Gate{Trust: trust}
	seedPin(t, fixture.deps.Store, pinOwnerA, pinPeer, keychain.PeerKeyPin{
		Fingerprint: peer.fingerprint, State: keychain.PeerKeyPinStateTOFU,
	})
	before := mustGetPin(t, fixture.deps, pinOwnerA, pinPeer)

	refused := wrapTo(fixture.deps, fixture.wrapped, peer, nil)
	if refused.Success || refused.ErrorCode != "key_transparency_unverified" {
		t.Fatalf("wrap to an unproven pin = %+v; want key_transparency_unverified", refused)
	}
	if refused.Data != nil {
		t.Fatalf("a refused wrap returned data: %+v", refused.Data)
	}
	if after := mustGetPin(t, fixture.deps, pinOwnerA, pinPeer); !reflect.DeepEqual(after, before) {
		t.Fatalf("the refusal changed the pin: %+v -> %+v", before, after)
	}

	accepted := wrapWithProofs(fixture.deps, fixture.wrapped, peer, &proofs[0], &proofs[1])
	if !accepted.Success {
		t.Fatalf("wrap with valid proofs of both keys = %s (%s)", accepted.Error, accepted.ErrorCode)
	}
	pin := mustGetPin(t, fixture.deps, pinOwnerA, pinPeer)
	if !pin.EncryptionKeyTransparencyVerified(pinOwnerA, pinPeer) {
		t.Fatalf("the proof of the encryption key was not recorded: %+v", pin.EncryptionKeyTransparency)
	}
	if !pin.KeyTransparencyVerified(pinOwnerA, pinPeer) || pin.State != keychain.PeerKeyPinStateTOFU ||
		pin.KeyTransparency.Source != keytransparency.StatementAccountKeyEnrollment {
		t.Fatalf("pin after a proven wrap = %+v (kt %+v)", pin, pin.KeyTransparency)
	}

	// A restart: a new process over the same keyring needs no proof again.
	restarted, _, _ := newTestDeps(t)
	restarted.Store = fixture.deps.Store
	restarted.KeyTransparency = keytransparency.Gate{Trust: trust}
	if again := wrapTo(restarted, fixture.wrapped, peer, nil); !again.Success {
		t.Fatalf("wrap after a restart to a proven pin = %s (%s)", again.Error, again.ErrorCode)
	}
}

func TestEvaluatingAPinNoProofStandsBehindRequiresTheEnrollmentProof(t *testing.T) {
	peer := newTrustKey(t)
	evidence, trust := enrollmentEvidenceFor(t, peer, trustPeerAccount)
	deps, _, store := newTestDeps(t)
	deps.KeyTransparency = keytransparency.Gate{Trust: trust}
	seedPin(t, store, pinOwnerA, trustPeerAccount, keychain.PeerKeyPin{
		Fingerprint: peer.fingerprint, State: keychain.PeerKeyPinStateTOFU,
	})
	request := proto.PeerKeyChainEvaluateRequest{
		OwnerAccountID: pinOwnerA, AccountID: trustPeerAccount, PublicKey: peer.pair.PublicKey,
	}
	if refused := HandlePeerKeyChainEvaluate(deps, request); refused.Success || refused.ErrorCode != "key_transparency_unverified" {
		t.Fatalf("evaluation of an unproven pin = %+v; want key_transparency_unverified", refused)
	}
	request.EnrollmentEvidence = &evidence
	got := evaluateData(t, HandlePeerKeyChainEvaluate(deps, request))
	if got.State != string(keychain.PeerKeyPinStateTOFU) || got.Advanced {
		t.Fatalf("evaluation with a proof = %+v", got)
	}
	if pin := mustGetPin(t, deps, pinOwnerA, trustPeerAccount); !pin.KeyTransparencyVerified(pinOwnerA, trustPeerAccount) {
		t.Fatalf("the proof was not recorded: %+v", pin)
	}
}

// A human's out-of-band check is a different fact from a log proof: the wrap
// still asks for the proof.
func TestAHumanVerifiedPinIsNotALogProof(t *testing.T) {
	peer := newTrustKey(t)
	_, trust := enrollmentEvidenceFor(t, peer, pinPeer)
	fixture := newWrapFixture(t)
	fixture.deps.KeyTransparency = keytransparency.Gate{Trust: trust}
	seedPin(t, fixture.deps.Store, pinOwnerA, pinPeer, keychain.PeerKeyPin{
		Fingerprint: peer.fingerprint, State: keychain.PeerKeyPinStateVerified, VerifiedAt: 1700000000,
	})
	if refused := wrapTo(fixture.deps, fixture.wrapped, peer, nil); refused.Success || refused.ErrorCode != "key_transparency_unverified" {
		t.Fatalf("wrap to a human-verified, unproven pin = %+v", refused)
	}
}

func TestALogProofCountsOnlyForItsOwnOwnerAccountAndKey(t *testing.T) {
	peer := newTrustKey(t)
	other := newTrustKey(t)
	_, trust := enrollmentEvidenceFor(t, peer, pinPeer)
	for name, record := range map[string]keychain.PeerKeyTransparency{
		"another owner":   {OwnerAccountID: pinOwnerB, AccountID: pinPeer, Fingerprint: peer.fingerprint},
		"another account": {OwnerAccountID: pinOwnerA, AccountID: pinPeer2, Fingerprint: peer.fingerprint},
		"another key":     {OwnerAccountID: pinOwnerA, AccountID: pinPeer, Fingerprint: other.fingerprint},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newWrapFixture(t)
			fixture.deps.KeyTransparency = keytransparency.Gate{Trust: trust}
			record.Source = keytransparency.StatementAccountKeyEnrollment
			record.VerifiedAt = 1700000000
			seedPin(t, fixture.deps.Store, pinOwnerA, pinPeer, keychain.PeerKeyPin{
				Fingerprint: peer.fingerprint, State: keychain.PeerKeyPinStateTOFU, KeyTransparency: &record,
			})
			if refused := wrapTo(fixture.deps, fixture.wrapped, peer, nil); refused.Success || refused.ErrorCode != "key_transparency_unverified" {
				t.Fatalf("a record for %s let the wrap through: %+v", name, refused)
			}
		})
	}
}

// With no trust file nothing changes: an unproven pin wraps as before.
func TestWithoutATrustFileAnUnprovenPinWrapsAsBefore(t *testing.T) {
	peer := newTrustKey(t)
	fixture := newWrapFixture(t)
	seedPin(t, fixture.deps.Store, pinOwnerA, pinPeer, keychain.PeerKeyPin{
		Fingerprint: peer.fingerprint, State: keychain.PeerKeyPinStateTOFU,
	})
	if resp := wrapTo(fixture.deps, fixture.wrapped, peer, nil); !resp.Success {
		t.Fatalf("wrap without a trust file = %s (%s)", resp.Error, resp.ErrorCode)
	}
	if pin := mustGetPin(t, fixture.deps, pinOwnerA, pinPeer); pin.KeyTransparency != nil {
		t.Fatalf("no proof was verified, yet the pin records one: %+v", pin.KeyTransparency)
	}
}

// A witnessed rotation carries the proof forward only from a key the log had
// already proven. From an unproven pin it does not, and the wrap is refused
// rather than treating the rotated key as proven.
func TestAWitnessedRotationCarriesTheProofOnlyFromAProvenKey(t *testing.T) {
	statement, newPair := signedRotationStatement(t)
	canonical, err := keytransparency.EncodeAccountKeyRotationStatement(statement)
	if err != nil {
		t.Fatal(err)
	}
	account := statement.AccountID
	proofs, trust := signedAccountEvidence(t, canonical, encryptionKeyStatementFor(t, newPair, account))
	statement.TransparencyEvidence = &proofs[0]

	for _, proven := range []bool{true, false} {
		fixture := newWrapFixture(t)
		fixture.deps.KeyTransparency = keytransparency.Gate{Trust: trust}
		pin := keychain.PeerKeyPin{Fingerprint: statement.OldFingerprint, State: keychain.PeerKeyPinStateTOFU}
		if proven {
			pin.KeyTransparency = &keychain.PeerKeyTransparency{
				OwnerAccountID: pinOwnerA, AccountID: account, Fingerprint: statement.OldFingerprint,
				Source: keytransparency.StatementAccountKeyEnrollment, VerifiedAt: 1700000000,
			}
		}
		seedPin(t, fixture.deps.Store, pinOwnerA, account, pin)
		before := mustGetPin(t, fixture.deps, pinOwnerA, account)
		request := proto.DEKRewrapForMemberRequest{
			WrappedForMeB64:             fixture.wrapped,
			WrappingAlg:                 wrapLabel,
			OtherPublicKey:              newPair.PublicKey,
			OtherEncryptionPublicKey:    encryptionPublicOf(newPair),
			OtherEncryptionKeySignature: vouchFor(newPair, account),
			OwnerAccountID:              pinOwnerA,
			OtherAccountID:              account,
			RotationStatements:          []proto.KeyRotationStatement{statement},
		}
		// The log proved the new signing key. The encryption key that came
		// with it needs its own proof.
		if resp := HandleDEKRewrapForMember(fixture.deps, request); resp.Success || resp.ErrorCode != "key_transparency_unverified" {
			t.Fatalf("rotation without a proof of the new encryption key (proven=%v) = %+v", proven, resp)
		}
		if after := mustGetPin(t, fixture.deps, pinOwnerA, account); !reflect.DeepEqual(after, before) {
			t.Fatalf("the refusal changed the pin: %+v -> %+v", before, after)
		}
		request.EncryptionKeyEvidence = &proofs[1]
		resp := HandleDEKRewrapForMember(fixture.deps, request)
		after := mustGetPin(t, fixture.deps, pinOwnerA, account)
		if proven {
			if !resp.Success {
				t.Fatalf("rotation from a proven key = %s (%s)", resp.Error, resp.ErrorCode)
			}
			if after.State != keychain.PeerKeyPinStateRotated || !after.KeyTransparencyVerified(pinOwnerA, account) ||
				after.KeyTransparency.Source != keytransparency.StatementAccountKeyRotation {
				t.Fatalf("pin after a proven rotation = %+v (kt %+v)", after, after.KeyTransparency)
			}
			if !after.EncryptionKeyTransparencyVerified(pinOwnerA, account) {
				t.Fatalf("the new encryption key is not recorded as proven: %+v", after.EncryptionKeyTransparency)
			}
			continue
		}
		if resp.Success || resp.ErrorCode != "key_transparency_unverified" {
			t.Fatalf("rotation from an unproven key = %+v; want key_transparency_unverified", resp)
		}
		if !reflect.DeepEqual(after, before) {
			t.Fatalf("the refusal changed the pin: %+v -> %+v", before, after)
		}
	}
}

// The MLS side: a Welcome tree leaf is still pinned on first use (MLS
// first-contact identity is not what this solves), but that pin carries no
// proof, so the wrap to it is refused. An entering leaf whose leaf binding the
// log proved records the proof.
func TestATreeLeafPinIsUnprovenAndAnEnteringLeafWithAProofIsProven(t *testing.T) {
	account := newTrustKey(t)
	spec := goodLeafSpec(t, pinPeer, verifyDevice, account)
	declaration := spec.declaration(t)
	payload, err := proto.EncodeMLSLeafExtension(declaration, spec.carriedPEM)
	if err != nil {
		t.Fatal(err)
	}
	leafOf := func(entering bool) mls.Leaf {
		return mls.Leaf{
			Identity: mls.CredentialIdentity(spec.accountID, spec.deviceID), SignatureKey: spec.leafKey,
			Declaration: payload, Entering: entering,
		}
	}
	canonical, err := keytransparency.EncodeMLSLeafBindingStatement(declaration, spec.carriedPEM)
	if err != nil {
		t.Fatal(err)
	}
	logged, trust := signedAccountEvidence(t, canonical, encryptionKeyStatementFor(t, account.pair, pinPeer))

	for _, entering := range []bool{false, true} {
		fixture := newWrapFixture(t)
		fixture.deps.KeyTransparency = keytransparency.Gate{Trust: trust}
		fixture.deps.Clock = func() time.Time { return time.Unix(verifyNow, 0) }
		var proofs []proto.KeyTransparencyEvidence
		if entering {
			proofs = []proto.KeyTransparencyEvidence{logged[0]}
		}
		v := NewMLSLeafVerifier(fixture.deps, pinOwnerA, nil, proofs)
		if err := v.VerifyLeaves([]mls.Leaf{leafOf(entering)}); err != nil {
			t.Fatalf("verify (entering=%v): %v", entering, err)
		}
		if err := v.Commit(); err != nil {
			t.Fatal(err)
		}
		pin := mustGetPin(t, fixture.deps, pinOwnerA, pinPeer)
		if pin.Fingerprint != account.fingerprint || pin.State != keychain.PeerKeyPinStateTOFU {
			t.Fatalf("pin (entering=%v) = %+v", entering, pin)
		}
		if got := pin.KeyTransparencyVerified(pinOwnerA, pinPeer); got != entering {
			t.Fatalf("pin proven = %v (entering=%v): %+v", got, entering, pin.KeyTransparency)
		}
		if !entering {
			if resp := wrapTo(fixture.deps, fixture.wrapped, account, nil); resp.Success || resp.ErrorCode != "key_transparency_unverified" {
				t.Fatalf("wrap to a tree-leaf pin = %+v; want key_transparency_unverified", resp)
			}
			continue
		}
		// The leaf proved the signing key only.
		if resp := wrapTo(fixture.deps, fixture.wrapped, account, nil); resp.Success || resp.ErrorCode != "key_transparency_unverified" {
			t.Fatalf("wrap to an entering-leaf pin without a proof of the encryption key = %+v", resp)
		}
		if resp := wrapWithProofs(fixture.deps, fixture.wrapped, account, nil, &logged[1]); !resp.Success {
			t.Fatalf("wrap to a proven entering-leaf pin = %s (%s)", resp.Error, resp.ErrorCode)
		}
		// A later entering leaf replaces the signing key's record and leaves
		// the encryption key's alone.
		v = NewMLSLeafVerifier(fixture.deps, pinOwnerA, nil, proofs)
		if err := v.VerifyLeaves([]mls.Leaf{leafOf(true)}); err != nil {
			t.Fatal(err)
		}
		if err := v.Commit(); err != nil {
			t.Fatal(err)
		}
		if resp := wrapTo(fixture.deps, fixture.wrapped, account, nil); !resp.Success {
			t.Fatalf("wrap after another entering leaf = %s (%s)", resp.Error, resp.ErrorCode)
		}
	}
}

// pin_get reports the proof state so the client knows to fetch the proof.
func TestPinGetReportsWhetherALogProofStandsBehindThePin(t *testing.T) {
	peer := newTrustKey(t)
	deps, _, store := newTestDeps(t)
	seedPin(t, store, pinOwnerA, pinPeer, keychain.PeerKeyPin{
		Fingerprint: peer.fingerprint, State: keychain.PeerKeyPinStateTOFU,
		KeyTransparency: &keychain.PeerKeyTransparency{
			OwnerAccountID: pinOwnerA, AccountID: pinPeer, Fingerprint: peer.fingerprint,
			Source: keytransparency.StatementAccountKeyEnrollment, VerifiedAt: 1700000000,
		},
	})
	seedPin(t, store, pinOwnerA, pinPeer2, keychain.PeerKeyPin{
		Fingerprint: crypto.AccountKeyFingerprint([]byte("x")), State: keychain.PeerKeyPinStateTOFU,
	})
	for account, want := range map[string]bool{pinPeer: true, pinPeer2: false} {
		resp := HandlePeerKeyPinGet(deps, proto.PeerKeyPinGetRequest{OwnerAccountID: pinOwnerA, AccountID: account})
		data, ok := resp.Data.(proto.PeerKeyPinGetResponseData)
		if !resp.Success || !ok || data.Pin == nil {
			t.Fatalf("pin_get(%s) = %+v", account, resp)
		}
		if data.Pin.KeyTransparencyVerified != want {
			t.Fatalf("pin_get(%s).key_transparency_verified = %v; want %v", account, data.Pin.KeyTransparencyVerified, want)
		}
	}
}
