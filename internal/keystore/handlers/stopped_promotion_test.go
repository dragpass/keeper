package handlers

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// stopPromotionAfter leaves store as a promotion that stopped after that many
// of its copies does: the generation is recorded, the first active items are
// the staged ones, and the staged slot is complete. At 0 nothing is copied. stage is a pendingDevice's: "signup" is the slot a
// rotation uses too.
func stopPromotionAfter(t *testing.T, store *testdouble.MemorySecretStore, stage string, written int) {
	t.Helper()
	staged := [keychain.AccountKeyPromotionWrites]string{
		config.PendingDragPassKeeperEncryptionPrivateKey, config.PendingDragPassKeeperEncryptionPublicKey,
		config.PendingDragPassKeeperPublicKey, config.PendingDragPassKeeperPrivateKey,
	}
	if stage == "recovery" {
		staged = [keychain.AccountKeyPromotionWrites]string{
			config.PendingRecoveryKeeperEncryptionPrivateKey, config.PendingRecoveryKeeperEncryptionPublicKey,
			config.PendingRecoveryKeeperPublicKey, config.PendingRecoveryKeeperPrivateKey,
		}
	}
	active := [keychain.AccountKeyPromotionWrites]string{
		config.DragPassKeeperEncryptionPrivateKey, config.DragPassKeeperEncryptionPublicKey,
		config.DragPassKeeperPublicKey, config.DragPassKeeperPrivateKey,
	}
	var record struct {
		AccountID string `json:"account_id"`
		PublicKey string `json:"public_key"`
	}
	encryption, err := store.Get(config.Service, staged[1])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(encryption), &record); err != nil {
		t.Fatal(err)
	}
	signing, err := store.Get(config.Service, staged[2])
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := crypto.AccountKeyFingerprint([]byte(signing))
	if err := store.Set(config.Service, keychain.AccountKeyGenerationAccount(record.AccountID, fingerprint), fmt.Sprintf(
		`{"v":1,"account_id":%q,"signing_fingerprint":%q,"encryption_fingerprint":%q}`,
		record.AccountID, fingerprint, crypto.AccountKeyFingerprint([]byte(record.PublicKey)))); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < written; i++ {
		value, err := store.Get(config.Service, staged[i])
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Set(config.Service, active[i], value); err != nil {
			t.Fatal(err)
		}
	}
}

// During a stopped promotion no active key is used, from its record on. Before
// the first copy the active pair is whole, but the server has replaced it.
// After that the active public half still matches itself, and only the
// encryption private key behind it is gone: a self-grant wrapped to the old
// encryption key would never open again.
func TestNoActiveKeyIsUsedDuringAStoppedPromotion(t *testing.T) {
	for stage, refusal := range map[string]errs.ErrorCode{
		"recovery": errs.ErrCodeAccountKeyStaged,
		"signup":   errs.ErrCodeAccountKeyRotationPending,
	} {
		for written := 0; written < keychain.AccountKeyPromotionWrites; written++ {
			what := fmt.Sprintf("%s after %d writes", stage, written)
			device := newPendingDevice(t, stage, true)
			oldPublic, err := keychain.GetPublicKey(device.store)
			if err != nil {
				t.Fatal(err)
			}
			stopPromotionAfter(t, device.store, stage, written)
			before := device.store.Snapshot()
			for _, public := range []string{oldPublic, device.staged.PublicKey} {
				assertRefused(t, HandleGroupDEKGenerateAndOpen(device.deps, proto.GroupDEKGenerateAndOpenRequest{MyPublicKey: public}),
					refusal, what+": generating a Group DEK")
				assertRefused(t, HandleGroupSessionOpen(device.deps, proto.GroupSessionOpenRequest{EncryptedGroupDEK: wrapForStoredKey(t, public), WrappingAlg: wrapLabel}),
					refusal, what+": opening a grant")
			}
			assertRefused(t, HandleSignChallengeToken(device.deps, proto.SignChallengeTokenRequest{
				ChallengeToken: pendingChallenge, Signature: serverSigned(pendingChallenge),
			}), refusal, what+": signing a challenge")
			assertRefused(t, HandleSignAliasWithTimestamp(device.deps, proto.SignAliasWithTimestampRequest{Alias: pendingAlias}),
				errs.ErrCodeNotFound, what+": signing the login alias")
			assertSnapshot(t, device.store, before, what)
		}
	}
}

// signaliaswithtimestamp sends a device whose promotion stopped to the staged
// keys, so the whole sign-in with them has to work in each of those states:
// its session code is what finishes the promotion. After the third write the
// active public key is already the account's, but no active key can sign.
func TestThePendingSignInResumesAStoppedPromotion(t *testing.T) {
	for _, stage := range []string{"recovery", "signup"} {
		for _, withActive := range []bool{false, true} {
			for written := 0; written <= keychain.AccountKeyPromotionWrites; written++ {
				t.Run(fmt.Sprintf("%s/active=%t/%d", stage, withActive, written), func(t *testing.T) {
					device := newPendingDevice(t, stage, withActive)
					stopPromotionAfter(t, device.store, stage, written)
					before := device.store.Snapshot()
					fingerprint := stagedFingerprint(device.staged)

					normal := HandleSignAliasWithTimestamp(device.deps, proto.SignAliasWithTimestampRequest{Alias: pendingAlias})
					challenge := HandleAuthLoginPendingSignChallenge(device.deps, device.challengeRequest(fingerprint))
					if written == keychain.AccountKeyPromotionWrites {
						// The active keys are whole: the normal sign-in works
						// and is the one to use.
						if !normal.Success {
							t.Fatalf("the alias is not signed with the promoted key: %s", normal.Error)
						}
						assertRefused(t, challenge, errs.ErrCodeValidation, "the pending sign-in with the active key")
					} else {
						assertRefused(t, normal, errs.ErrCodeNotFound, "signing the alias")
						alias := HandleAuthLoginPendingSignAlias(device.deps, proto.AuthLoginPendingSignAliasRequest{Alias: pendingAlias})
						if !alias.Success {
							t.Fatalf("pending alias: %s (%s)", alias.Error, alias.ErrorCode)
						}
						candidates := alias.Data.(proto.AuthLoginPendingSignAliasResponseData).Candidates
						if len(candidates) != 1 || candidates[0].PublicKeyFingerprint != fingerprint {
							t.Fatalf("candidates = %+v", candidates)
						}
						if !challenge.Success {
							t.Fatalf("pending challenge: %s (%s)", challenge.Error, challenge.ErrorCode)
						}
						if !verifiesWith(t, device.staged.PublicKey, pendingChallenge, challenge.Data.(proto.SignChallengeTokenResponseData).Signature) {
							t.Fatal("the challenge signature is not the staged key's")
						}
					}
					assertSnapshot(t, device.store, before, "the sign-in")

					if response := saveSignedSessionCode(device.deps, serverSessionCode(t, encryptionPublicOf(device.staged), "resumed-code")); !response.Success {
						t.Fatalf("savesessioncode: %s (%s)", response.Error, response.ErrorCode)
					}
					signing, err := keychain.GetSigningPrivateKeyForUse(device.store)
					if err != nil || signing != device.staged.PrivateKey {
						t.Fatalf("the promotion is not finished: %v", err)
					}
					if staged, err := keychain.StagedAccountKeypairs(device.store); err != nil || len(staged) != 0 {
						t.Fatalf("%d staged slots outlived the promotion: %v", len(staged), err)
					}
				})
			}
		}
	}
}

// Another RK24 recovery does not replace the staged keys of one whose
// promotion stopped, and that one can still be finished.
func TestARecoveryDoesNotReplaceAHalfPromotedOne(t *testing.T) {
	for written := 0; written < keychain.AccountKeyPromotionWrites; written++ {
		stage := newRecoveryStage(t, true)
		first := stage.prepare(t)
		stopPromotionAfter(t, stage.store, "recovery", written)
		before := stage.store.Snapshot()

		response := HandleAuthRecoveryPrepare(stage.deps, stage.prepareRequest(stage.begin(t, stageRecoveryKey)))
		assertRefused(t, response, errs.ErrCodeAccountKeyStaged, fmt.Sprintf("another recovery after %d writes", written))
		assertSnapshot(t, stage.store, before, "a refused recovery")

		if response := saveSessionCode(stage.deps, serverSessionCode(t, first.NewEncryptionPublicKey, stageNewSession)); !response.Success {
			t.Fatalf("finishing the first recovery after %d writes: %s", written, response.Error)
		}
		if signing, err := keychain.GetSigningPrivateKeyForUse(stage.store); err != nil || signing == stage.oldKey.pair.PrivateKey {
			t.Fatalf("after %d writes the first recovery's keys are not active: %v", written, err)
		}
	}
}

// Nor does another signup: on a device without an active key the staged
// signup answers first, whatever its promotion reached.
func TestASignupDoesNotReplaceAHalfPromotedOne(t *testing.T) {
	for written := 0; written < keychain.AccountKeyPromotionWrites; written++ {
		device := newPendingDevice(t, "signup", false)
		stopPromotionAfter(t, device.store, "signup", written)
		before := device.store.Snapshot()
		response := HandleAuthSignupPrepare(device.deps, proto.AuthSignupPrepareRequest{
			Alias: pendingAlias, Password: pendingPassword, RecoveryKey: stageRecoveryKey,
		})
		assertRefused(t, response, errs.ErrCodeSignupPending, fmt.Sprintf("another signup after %d writes", written))
		assertSnapshot(t, device.store, before, "a refused signup")
	}
}

// Nothing drops the staged set of a promotion that began: not the abort of a
// rotation, a recovery or a signup, and not another rotation. Promoting again
// finishes the rotation from every stop.
func TestAStoppedPromotionIsNotAborted(t *testing.T) {
	for written := 0; written < keychain.AccountKeyPromotionWrites; written++ {
		what := fmt.Sprintf(" after %d writes", written)

		recovery := newPendingDevice(t, "recovery", true)
		stopPromotionAfter(t, recovery.store, "recovery", written)
		before := recovery.store.Snapshot()
		assertRefused(t, HandleAuthRecoveryAbort(recovery.deps, proto.AuthRecoveryAbortRequest{NewPublicKey: recovery.staged.PublicKey}),
			errs.ErrCodeAccountKeyStaged, "aborting the recovery"+what)
		assertSnapshot(t, recovery.store, before, "a refused recovery abort"+what)

		signup := newPendingDevice(t, "signup", false)
		stopPromotionAfter(t, signup.store, "signup", written)
		before = signup.store.Snapshot()
		assertRefused(t, HandleAuthSignupAbort(signup.deps, proto.AuthSignupAbortRequest{PublicKey: signup.staged.PublicKey}),
			errs.ErrCodeAccountKeyRotationPending, "aborting the signup"+what)
		assertSnapshot(t, signup.store, before, "a refused signup abort"+what)

		deps, _, store := newTestDeps(t)
		setupHandlerKeyPair(t, store)
		prepare := proto.RotateUserKeypairPrepareRequest{
			AccountID: testdouble.AccountID, Reason: proto.KeyRotationReasonVoluntary, RotatedAt: 1758240000,
			ChallengeToken: "c", ServerSignature: "s",
		}
		prepared := HandleRotateUserKeypairPrepare(deps, prepare)
		if !prepared.Success {
			t.Fatal(prepared.Error)
		}
		rotated := prepared.Data.(proto.RotateUserKeypairPrepareResponseData)
		stopPromotionAfter(t, store, "signup", written)
		before = store.Snapshot()
		assertRefused(t, HandleRotateUserKeypairAbort(deps, proto.RotateUserKeypairAbortRequest{}),
			errs.ErrCodeAccountKeyRotationPending, "aborting the rotation"+what)
		assertRefused(t, HandleRotateUserKeypairPrepare(deps, prepare),
			errs.ErrCodeAccountKeyRotationPending, "preparing another rotation"+what)
		assertSnapshot(t, store, before, "a refused abort or prepare"+what)
		if response := HandleRotateUserKeypairPromote(deps, proto.RotateUserKeypairPromoteRequest{
			ConfirmationToken:     "resume",
			ConfirmationPayload:   futureRotateConfirmationPayloadForTest(t, "resume", rotated.NewPublicKey),
			ConfirmationSignature: "any",
		}); !response.Success {
			t.Fatalf("promoting again%s: %s (%s)", what, response.Error, response.ErrorCode)
		}
		public, err := keychain.GetPublicKey(store)
		if err != nil || public != rotated.NewPublicKey {
			t.Fatalf("the rotation is not finished%s: %v", what, err)
		}
		if _, err := keychain.GetActivePublicKeys(store); err != nil {
			t.Fatalf("the rotated keys are not usable%s: %v", what, err)
		}
	}
}
