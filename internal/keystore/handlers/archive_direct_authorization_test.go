package handlers

import (
	"bytes"
	"encoding/base64"
	"reflect"
	"testing"

	"github.com/dragpass/keeper/config"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

func TestArchiveDirectMissingAuthorityHasNoEffects(t *testing.T) {
	d, _, store := newTestDeps(t)
	archive, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := keychain.SaveArchivePrivateKey(store, archive.PrivateKey); err != nil {
		t.Fatal(err)
	}
	pub, err := cryptotest.ParsePublicKey(archive.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := crypto.EncryptData(cryptotest.Public(pub), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	req := proto.ArchiveUnwrapAndRewrapRequest{WrappedForArchiveB64: base64.StdEncoding.EncodeToString(ciphertext), WrappingAlg: wrapLabel, RecipientPublicKey: recipient.PublicKey, RecipientEncryptionPublicKey: encryptionPublicOf(recipient), RecipientEncryptionKeySignature: vouchFor(recipient, archivePinMember), OwnerAccountID: archivePinOwner, RecipientAccountID: archivePinMember}
	before := store.Snapshot()
	response := HandleArchiveUnwrapAndRewrap(d, req)
	if response.Success || response.Data != nil {
		t.Fatal("archive DEK rewrapped without server authority")
	}
	if !reflect.DeepEqual(before, store.Snapshot()) {
		t.Fatal("unauthorized rewrap changed pin state")
	}
}

func TestArchiveDirectPreparedSignedRoundTrip(t *testing.T) {
	f := newAuditFixture(t)
	f.deps.GroupRewrapChallenges = NewGroupRewrapChallengeStore()
	device := "55555555-5555-4555-8555-555555555555"
	if err := f.store.Set(config.Service, config.DeviceID, device); err != nil {
		t.Fatal(err)
	}
	archive, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := keychain.SaveArchivePrivateKey(f.store, archive.PrivateKey); err != nil {
		t.Fatal(err)
	}
	req := proto.ArchiveUnwrapAndRewrapRequest{OrgID: f.v.OrgID, OwnerAccountID: f.v.AccountID, RecipientAccountID: archivePinMember, RecipientPublicKey: f.pubPEM, RecipientEncryptionPublicKey: encryptionPublicOf(f.pair), RecipientEncryptionKeySignature: vouchFor(f.pair, archivePinMember), GrantContext: legacyContext(f.v), WrappedForArchiveB64: f.wrapToMe(t, archive.PublicKey, legacyContext(f.v)), WrappingAlg: wrapLabel}
	prepared := HandleGroupRewrapPrepare(f.deps, proto.GroupRewrapPrepareRequest{Operation: "archive_member_regrant", SourceKind: "stored_archive", TokenID: "66666666-6666-4666-8666-666666666666", SessionIssuedAtNanos: 123, Archive: &req})
	if !prepared.Success {
		t.Fatalf("archive preparation refused: %s", prepared.ErrorCode)
	}
	p := prepared.Data.(proto.GroupRewrapPrepareResponseData)
	decision := proto.GroupRewrapDecision{Challenge: p.Challenge, AccountID: f.v.AccountID, DeviceID: device, TokenID: "66666666-6666-4666-8666-666666666666", SessionIssuedAtNanos: 123, Operation: p.Operation, OrgID: p.OrgID, GroupID: p.GroupID, DEKVersion: p.DEKVersion, SourceKind: p.SourceKind, SourceGrantDigest: p.SourceGrantDigest, SourcePolicy: p.SourcePolicy, OutputPolicy: p.OutputPolicy, RequestDigest: p.RequestDigest, RecipientsDigest: p.RecipientsDigest, IssuedAt: f.clock.now().Unix(), ExpiresAt: f.clock.now().Unix() + 10, ServerKeyVersion: 1}
	decision.Signature = f.sign(t, proto.GroupRewrapDecisionCanonical(decision))
	req.Decision = &decision
	before := f.store.(*testdouble.MemorySecretStore).Snapshot()
	for _, kind := range []string{"recipient", "encryption key evidence", "source", "signature", "operation"} {
		changed := req
		altered := decision
		changed.Decision = &altered
		switch kind {
		case "recipient":
			changed.RecipientAccountID = "88888888-8888-4888-8888-888888888888"
		case "encryption key evidence":
			changed.EncryptionKeyEvidence = &proto.KeyTransparencyEvidence{StatementB64: "AA=="}
		case "source":
			changed.WrappedForArchiveB64 = "AA=="
		case "signature":
			altered.Signature = "AA=="
		case "operation":
			altered.Operation = "quorum_combine"
			altered.Signature = f.sign(t, proto.GroupRewrapDecisionCanonical(altered))
		}
		rejected := HandleArchiveUnwrapAndRewrap(f.deps, changed)
		if rejected.Success || rejected.Data != nil {
			t.Fatalf("changed %s returned a grant", kind)
		}
		if !reflect.DeepEqual(before, f.store.(*testdouble.MemorySecretStore).Snapshot()) {
			t.Fatalf("changed %s mutated private state", kind)
		}
	}
	response := HandleArchiveUnwrapAndRewrap(f.deps, req)
	if !response.Success {
		t.Fatalf("authorized archive regrant refused: %s", response.ErrorCode)
	}
	out := response.Data.(proto.ArchiveUnwrapAndRewrapResponseData)
	encrypted, err := base64.StdEncoding.DecodeString(out.EncryptedForOtherB64)
	if err != nil {
		t.Fatal(err)
	}
	priv := encryptionPrivateOf(t, f.pubPEM)
	actual, err := unwrapGrant(priv, encrypted, wrapLabel, legacyContext(f.v))
	if err != nil || !bytes.Equal(actual, mustHex(t, f.v.GroupDEKHex)) {
		t.Fatal("authorized archive result changed the DEK")
	}
	if replay := HandleArchiveUnwrapAndRewrap(f.deps, req); replay.Success || replay.Data != nil {
		t.Fatal("reused archive regrant returned output")
	}
}
