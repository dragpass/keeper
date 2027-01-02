package handlers

import (
	"maps"
	"reflect"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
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
			WrappedForMeB64: fixture.wrapped, OwnerAccountID: pinOwnerA,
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
