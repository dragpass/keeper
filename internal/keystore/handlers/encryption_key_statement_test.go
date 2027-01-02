package handlers

import (
	"encoding/base64"
	"maps"
	"testing"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// Every action that wraps a Group DEK for another account wraps to the
// account's encryption key, and only with the statement of the signing key
// the pin accepted. The server relays all three values.

const (
	statementPeer = "22222222-2222-4222-8222-222222222222"
	// statementFirst is the good recipient in front of the one under test in
	// the batch action; its signing pair is archiveSelfFixture.first.
	statementFirst = "33333333-3333-4333-8333-333333333333"
)

// peerWrap is one action that wraps a Group DEK for one named recipient. call
// returns the response and, on success, the wrap.
type peerWrap struct {
	name string
	call func(proto.DEKRewrapRecipient) (proto.BaseResponse, string)
}

func newPeerWraps(t *testing.T) (*archiveSelfFixture, []peerWrap) {
	t.Helper()
	f := newArchiveSelfFixture(t)
	wrappedForMe := wrapForStoredKey(t, f.own.PublicKey)
	first, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	f.first = first
	return &f, []peerWrap{
		{"dek_rewrap_for_member", func(r proto.DEKRewrapRecipient) (proto.BaseResponse, string) {
			response := HandleDEKRewrapForMember(f.deps, proto.DEKRewrapForMemberRequest{
				WrappedForMeB64: wrappedForMe, WrappingAlg: wrapLabel, OwnerAccountID: archivePinOwner,
				OtherAccountID: r.AccountID, OtherPublicKey: r.PublicKey,
				OtherEncryptionPublicKey: r.EncryptionPublicKey, OtherEncryptionKeySignature: r.EncryptionKeySignature,
				RotationStatements: r.RotationStatements, EnrollmentEvidence: r.EnrollmentEvidence,
				EncryptionKeyEvidence: r.EncryptionKeyEvidence,
			})
			if !response.Success {
				return response, ""
			}
			return response, response.Data.(proto.DEKRewrapForMemberResponseData).EncryptedForOtherB64
		}},
		{"dek_unwrap_and_rewrap_for_many", func(r proto.DEKRewrapRecipient) (proto.BaseResponse, string) {
			// A good recipient in front: a refusal must cover the whole call.
			response := HandleDEKUnwrapAndRewrapForMany(f.deps, proto.DEKUnwrapAndRewrapForManyRequest{
				WrappedForMeB64: wrappedForMe, WrappingAlg: wrapLabel, OwnerAccountID: archivePinOwner,
				Recipients: []proto.DEKRewrapRecipient{vouchedRecipient(first, statementFirst), r},
			})
			if !response.Success {
				return response, ""
			}
			return response, response.Data.(proto.DEKUnwrapAndRewrapForManyResponseData).EncryptedForRecipientsB64[1]
		}},
		{"archive_unwrap_and_rewrap", func(r proto.DEKRewrapRecipient) (proto.BaseResponse, string) {
			response := archiveUnwrapAndRewrap(f.deps, proto.ArchiveUnwrapAndRewrapRequest{
				WrappedForArchiveB64: f.wrappedB64, WrappingAlg: wrapLabel, OwnerAccountID: archivePinOwner,
				RecipientAccountID: r.AccountID, RecipientPublicKey: r.PublicKey,
				RecipientEncryptionPublicKey: r.EncryptionPublicKey, RecipientEncryptionKeySignature: r.EncryptionKeySignature,
				RotationStatements: r.RotationStatements, EnrollmentEvidence: r.EnrollmentEvidence,
				EncryptionKeyEvidence: r.EncryptionKeyEvidence,
			})
			if !response.Success {
				return response, ""
			}
			return response, response.Data.(proto.ArchiveUnwrapAndRewrapResponseData).EncryptedForOtherB64
		}},
		{"archive_quorum_combine_and_rewrap", func(r proto.DEKRewrapRecipient) (proto.BaseResponse, string) {
			response := archiveQuorumCombineAndRewrap(f.deps, testOrgA, proto.ArchiveQuorumCombineAndRewrapRequest{
				RewrappedShares: f.rewrapped, WrappedOldDEKB64: f.wrappedB64, WrappingAlg: wrapLabel,
				OwnerAccountID: archivePinOwner, Recipients: []proto.DEKRewrapRecipient{r},
			})
			if !response.Success {
				return response, ""
			}
			return response, response.Data.(proto.ArchiveQuorumCombineAndRewrapResponseData).Grants[0].EncryptedGroupDEKB64
		}},
	}
}

func opensWith(t *testing.T, private *crypto.PrivateKey, wrapped string) bool {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	_, err = unwrapGrant(private, raw, wrapLabel, nil)
	return err == nil
}

func signingPrivateOf(t *testing.T, pair *crypto.KeyPair) *crypto.PrivateKey {
	t.Helper()
	key, err := cryptotest.ParsePrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return cryptotest.Private(key)
}

func TestAPeerWrapNeedsThePeersStatementForItsEncryptionKey(t *testing.T) {
	f, wraps := newPeerWraps(t)
	peer, _ := crypto.GenerateRSAKeyPair()
	attacker, _ := crypto.GenerateRSAKeyPair()
	good := vouchedRecipient(peer, statementPeer)
	refused := map[string]func(*proto.DEKRewrapRecipient){
		"no encryption key and no statement": func(r *proto.DEKRewrapRecipient) { r.EncryptionPublicKey, r.EncryptionKeySignature = "", "" },
		"no statement":                       func(r *proto.DEKRewrapRecipient) { r.EncryptionKeySignature = "" },
		"no encryption key":                  func(r *proto.DEKRewrapRecipient) { r.EncryptionPublicKey = "" },
		"the signing key as the wrap target": func(r *proto.DEKRewrapRecipient) { r.EncryptionPublicKey = r.PublicKey },
		"the server's own encryption key": func(r *proto.DEKRewrapRecipient) {
			r.EncryptionPublicKey = encryptionPublicOf(attacker)
		},
		"a statement by another signing key": func(r *proto.DEKRewrapRecipient) {
			r.EncryptionPublicKey, r.EncryptionKeySignature = encryptionPublicOf(attacker), vouchFor(attacker, statementPeer)
		},
		"a statement for another account": func(r *proto.DEKRewrapRecipient) {
			r.EncryptionKeySignature = vouchFor(peer, "44444444-4444-4444-8444-444444444444")
		},
		"a weak encryption key": func(r *proto.DEKRewrapRecipient) { r.EncryptionPublicKey = cryptotest.WeakPublicKeyPEM(t) },
	}
	for _, wrap := range wraps {
		for name, edit := range refused {
			recipient := good
			edit(&recipient)
			before := pinsOf(f.store)
			response, _ := wrap.call(recipient)
			if response.Success || response.ErrorCode != string(errs.ErrCodePeerKeyChanged) || response.Data != nil {
				t.Fatalf("%s with %s = %+v, want peer_key_changed without data", wrap.name, name, response)
			}
			if after := pinsOf(f.store); !maps.Equal(before, after) {
				t.Fatalf("%s with %s: a refused wrap wrote a pin", wrap.name, name)
			}
		}
	}
	for _, wrap := range wraps {
		response, wrapped := wrap.call(good)
		if !response.Success {
			t.Fatalf("%s with the peer's statement: %s (%s)", wrap.name, response.Error, response.ErrorCode)
		}
		if !opensWith(t, encryptionPrivateOf(t, peer.PublicKey), wrapped) {
			t.Fatalf("%s: the wrap does not open with the peer's encryption key", wrap.name)
		}
		if opensWith(t, signingPrivateOf(t, peer), wrapped) {
			t.Fatalf("%s wrapped to the peer's signing key", wrap.name)
		}
	}
}

// pinsOf is the store without what the archive session and owner records of a
// call change.
func pinsOf(store *testdouble.MemorySecretStore) map[string]string {
	pins := store.Snapshot()
	maps.DeleteFunc(pins, func(key, _ string) bool {
		name := key[len(config.Service)+1:]
		return len(name) < len(config.PeerKeyPinPrefix) || name[:len(config.PeerKeyPinPrefix)] != config.PeerKeyPinPrefix
	})
	return pins
}

// A recipient that is this Keeper's own account is wrapped to with the
// encryption key in its keychain. What the request carries beside the signing
// key does not matter, so a server cannot put its own key there.
func TestAWrapForTheOwnAccountGoesToTheKeychainsEncryptionKey(t *testing.T) {
	f, wraps := newPeerWraps(t)
	attacker, _ := crypto.GenerateRSAKeyPair()
	for _, wrap := range wraps {
		for name, recipient := range map[string]proto.DEKRewrapRecipient{
			"nothing beside the signing key": {AccountID: archivePinOwner, PublicKey: f.own.PublicKey},
			"a foreign encryption key": {
				AccountID: archivePinOwner, PublicKey: f.own.PublicKey,
				EncryptionPublicKey: encryptionPublicOf(attacker), EncryptionKeySignature: vouchFor(attacker, archivePinOwner),
			},
		} {
			response, wrapped := wrap.call(recipient)
			if !response.Success {
				t.Fatalf("%s with %s: %s (%s)", wrap.name, name, response.Error, response.ErrorCode)
			}
			if !opensWith(t, encryptionPrivateOf(t, f.own.PublicKey), wrapped) {
				t.Fatalf("%s with %s: not wrapped to the own encryption key", wrap.name, name)
			}
		}
	}
}

// A grant wrapped to the account's signing key does not open: the key that
// signs is never used to decrypt.
func TestAGrantToTheSigningKeyDoesNotOpen(t *testing.T) {
	deps, _, store := newTestDeps(t)
	signingPEM, _ := setupHandlerKeyPair(t, store)
	signing, err := cryptotest.ParsePublicKey(signingPEM)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := wrapGrant(cryptotest.Public(signing), make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	response := HandleGroupSessionOpen(deps, proto.GroupSessionOpenRequest{EncryptedGroupDEK: base64.StdEncoding.EncodeToString(grant), WrappingAlg: wrapLabel})
	assertRefused(t, response, errs.ErrCodeCryptoFailure, "a grant wrapped to the signing key")
	if response := HandleGroupSessionOpen(deps, proto.GroupSessionOpenRequest{EncryptedGroupDEK: wrapForStoredKey(t, signingPEM), WrappingAlg: wrapLabel}); !response.Success {
		t.Fatalf("a grant wrapped to the encryption key: %s", response.Error)
	}
}

// The same for the session code, which also decides what is promoted.
func TestASessionCodeToTheSigningKeyPromotesNothing(t *testing.T) {
	for _, stage := range []string{"recovery", "signup"} {
		device := newPendingDevice(t, stage, true)
		before := device.store.Snapshot()
		assertRefused(t, saveSignedSessionCode(device.deps, serverSessionCode(t, device.staged.PublicKey, "code")),
			errs.ErrCodeCryptoFailure, stage+": a session code to the staged signing key")
		assertSnapshot(t, device.store, before, stage+": a session code to the staged signing key")

		if response := saveSignedSessionCode(device.deps, serverSessionCode(t, encryptionPublicOf(device.staged), "code")); !response.Success {
			t.Fatalf("%s: %s", stage, response.Error)
		}
		signing, err := keychain.GetSigningPrivateKeyForUse(device.store)
		if err != nil || signing != device.staged.PrivateKey {
			t.Fatalf("%s: active signing key after the promotion: %v", stage, err)
		}
		encryption, err := keychain.GetEncryptionPrivateKeyForUse(device.store)
		if err != nil || encryption != testdouble.EncryptionPairOf(device.staged.PublicKey).PrivateKey {
			t.Fatalf("%s: active encryption key after the promotion: %v", stage, err)
		}
	}
}

// The commitment of a rewrap decision names the key that is wrapped to: an
// account's encryption key, the archive key for the archive.
func TestRewrapCommitmentsNameTheEncryptionKey(t *testing.T) {
	f := newAuditFixture(t)
	peer, _ := crypto.GenerateRSAKeyPair()
	archive, _ := crypto.GenerateRSAKeyPair()
	request := proto.DEKUnwrapAndRewrapForManyRequest{
		WrappedForMeB64: f.wrapToMe(t, f.pubPEM, legacyContext(f.v)),
		WrappingAlg:     wrapLabel,
		OwnerAccountID:  f.v.AccountID, GrantContext: legacyContext(f.v),
		Recipients: []proto.DEKRewrapRecipient{
			{PublicKey: f.pubPEM}, vouchedRecipient(peer, statementPeer), {PublicKey: archive.PublicKey, OrgArchive: true},
		},
	}
	_, _, recipients, err := batchRewrapCommitments(f.deps, request)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []struct{ kind, key string }{
		{"self", testdouble.EncryptionPairOf(f.pubPEM).PublicKey},
		{"account", encryptionPublicOf(peer)},
		{"archive", archive.PublicKey},
	} {
		fingerprint, err := crypto.RewrapKeyFingerprint(want.key)
		if err != nil {
			t.Fatal(err)
		}
		if recipients[i].Kind != want.kind || recipients[i].KeyFingerprint != fingerprint {
			t.Fatalf("recipient %d = %+v, want %s %s", i, recipients[i], want.kind, fingerprint)
		}
	}

	// A prepare already refuses what the wrap would.
	f.deps.GroupRewrapChallenges = NewGroupRewrapChallengeStore()
	if err := f.store.Set(config.Service, config.DeviceID, "55555555-5555-4555-8555-555555555555"); err != nil {
		t.Fatal(err)
	}
	request.Recipients[1].EncryptionKeySignature = ""
	response := HandleGroupRewrapPrepare(f.deps, proto.GroupRewrapPrepareRequest{
		Operation: "rotation_old_grants", SourceKind: "stored_member",
		TokenID: "66666666-6666-4666-8666-666666666666", SessionIssuedAtNanos: 123, Many: &request,
	})
	assertRefused(t, response, errs.ErrCodePeerKeyChanged, "a prepare for a recipient without a statement")
	if f.deps.GroupRewrapChallenges.Len() != 0 {
		t.Fatal("a refused prepare left a challenge")
	}
}

// While a promotion stopped between two writes, the actions answer with the
// code that tells the client what to resume, the login alias with the code
// that sends it to the staged keys, and neither an abort nor a new prepare
// drops the staged set.
func TestAStoppedRotationPromotionIsAnsweredWithResume(t *testing.T) {
	deps, _, store := newTestDeps(t)
	signingPEM, _ := setupHandlerKeyPair(t, store)
	staged, _ := crypto.GenerateRSAKeyPair()
	if err := keychain.StagePendingAccountKeys(store, testdouble.AccountKeysOf(staged, testdouble.AccountID)); err != nil {
		t.Fatal(err)
	}
	// The first two writes of the promotion, the encryption half.
	for active, pending := range map[string]string{
		config.DragPassKeeperEncryptionPrivateKey: config.PendingDragPassKeeperEncryptionPrivateKey,
		config.DragPassKeeperEncryptionPublicKey:  config.PendingDragPassKeeperEncryptionPublicKey,
	} {
		value, err := store.Get(config.Service, pending)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Set(config.Service, active, value); err != nil {
			t.Fatal(err)
		}
	}
	before := store.Snapshot()

	assertRefused(t, HandleGroupSessionOpen(deps, proto.GroupSessionOpenRequest{EncryptedGroupDEK: wrapForStoredKey(t, signingPEM), WrappingAlg: wrapLabel}),
		errs.ErrCodeAccountKeyRotationPending, "opening a grant")
	assertRefused(t, HandleSignChallengeToken(deps, proto.SignChallengeTokenRequest{ChallengeToken: "c", Signature: "s"}),
		errs.ErrCodeAccountKeyRotationPending, "signing a challenge")
	assertRefused(t, HandleGroupDEKGenerateAndOpen(deps, proto.GroupDEKGenerateAndOpenRequest{MyPublicKey: signingPEM}),
		errs.ErrCodeAccountKeyRotationPending, "wrapping to the own account")
	assertRefused(t, HandleSignAliasWithTimestamp(deps, proto.SignAliasWithTimestampRequest{Alias: "alice"}),
		errs.ErrCodeNotFound, "signing the login alias")
	assertRefused(t, HandleRotateUserKeypairAbort(deps, proto.RotateUserKeypairAbortRequest{}),
		errs.ErrCodeAccountKeyRotationPending, "aborting the rotation")
	assertRefused(t, HandleRotateUserKeypairPrepare(deps, proto.RotateUserKeypairPrepareRequest{
		AccountID: testdouble.AccountID, Reason: proto.KeyRotationReasonVoluntary, RotatedAt: 1758240000,
		ChallengeToken: "c", ServerSignature: "s",
	}), errs.ErrCodeAccountKeyRotationPending, "preparing another rotation")
	assertSnapshot(t, store, before, "a refused action during a stopped promotion")

	response := HandleRotateUserKeypairPromote(deps, proto.RotateUserKeypairPromoteRequest{
		ConfirmationToken:     "resume",
		ConfirmationPayload:   futureRotateConfirmationPayloadForTest(t, "resume", staged.PublicKey),
		ConfirmationSignature: "any",
	})
	if !response.Success {
		t.Fatalf("resuming the promotion: %s (%s)", response.Error, response.ErrorCode)
	}
	if response := HandleGroupSessionOpen(deps, proto.GroupSessionOpenRequest{EncryptedGroupDEK: wrapForStoredKey(t, staged.PublicKey), WrappingAlg: wrapLabel}); !response.Success {
		t.Fatalf("opening a grant after the resume: %s", response.Error)
	}
}

// A rotation answers with both new keys, vouched for, and its promote makes
// both active.
func TestARotationReplacesBothKeysTogether(t *testing.T) {
	deps, _, store := newTestDeps(t)
	setupHandlerKeyPair(t, store)
	response := HandleRotateUserKeypairPrepare(deps, proto.RotateUserKeypairPrepareRequest{
		AccountID: testdouble.AccountID, Reason: proto.KeyRotationReasonVoluntary, RotatedAt: 1758240000,
		ChallengeToken: "c", ServerSignature: "s",
	})
	if !response.Success {
		t.Fatal(response.Error)
	}
	data := response.Data.(proto.RotateUserKeypairPrepareResponseData)
	encryptionKey, err := proto.VerifyAccountEncryptionKey(testdouble.AccountID, data.NewPublicKey,
		data.NewEncryptionPublicKey, data.NewEncryptionKeyAlg, data.NewEncryptionKeySignature)
	if err != nil {
		t.Fatalf("the new signing key does not vouch for the new encryption key: %v", err)
	}
	if promoted := HandleRotateUserKeypairPromote(deps, proto.RotateUserKeypairPromoteRequest{
		ConfirmationToken:     "done",
		ConfirmationPayload:   futureRotateConfirmationPayloadForTest(t, "done", data.NewPublicKey),
		ConfirmationSignature: "any",
	}); !promoted.Success {
		t.Fatal(promoted.Error)
	}
	active, err := keychain.GetActivePublicKeys(store)
	if err != nil {
		t.Fatal(err)
	}
	if !active.Encryption.Equal(encryptionKey) {
		t.Fatal("the active encryption key is not the one the prepare answered with")
	}
}
