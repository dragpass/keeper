package handlers

import (
	"bytes"
	"crypto/rand"
	"encoding/pem"
	"path/filepath"
	"testing"

	"github.com/awnumar/memguard"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/chatstate"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/recoverykey"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

const thiefPassword = "a password of the thief"

// wrapsOf returns the password wrap and the device wrap of dek.
func wrapsOf(t *testing.T, d Deps, password string, deviceKey, dek []byte) (passwordWrap, deviceWrap string) {
	t.Helper()
	typed := memguard.NewBufferFromBytes([]byte(password))
	defer typed.Destroy()
	passwordWrap, response := passwordWrapDEK(d, typed, dek)
	deviceWrap, err := crypto.AESGCMEncryptBase64(rand.Reader, deviceKey, dek)
	if !response.Success || err != nil {
		t.Fatalf("wraps: %+v %v", response, err)
	}
	return passwordWrap, deviceWrap
}

// Somebody who can call Keeper, but knows neither the password nor the
// recovery key, hands it a password wrap of their own. The device's DEK stays
// the account's, and even a slot that holds the other DEK confirms nothing.
func TestReissueIsNotConfirmedByAnotherPersonalDEK(t *testing.T) {
	s := newReissueStage(t)
	deviceKey, thiefDEK := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x66}, 32)
	thiefWrap, thiefSlot := wrapsOf(t, s.deps, thiefPassword, deviceKey, thiefDEK)

	s.wantRefused(t, "restoring another DEK", errs.ErrCodeCryptoFailure, func() proto.BaseResponse {
		return HandleDEKRotateToDeviceKey(s.deps, proto.DEKRotateToDeviceKeyRequest{Password: thiefPassword, EncryptedDEKB64: thiefWrap})
	})
	if err := keychain.SavePersonalDeviceWrappedDEK(s.store, thiefSlot); err != nil {
		t.Fatal(err)
	}
	s.encryptedDEK = thiefWrap
	f := s.passwordFields(t, reissueChallenge)
	s.open(t, f)
	s.wantTry(t, f.challenge, thiefPassword, false, 4)
	s.wantRefused(t, "the keys", errs.ErrCodeNotFound, func() proto.BaseResponse { return HandleAuthRecoveryReissuePrepare(s.deps, s.withPassword(f)) })
}

// Every action that puts a DEK into the slot, or wraps one again.
func TestEveryWriterOfThePersonalDEKKeepsTheAccounts(t *testing.T) {
	deviceKey, thiefDEK := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x66}, 32)
	type writer struct {
		name    string
		prepare func(*reissueStage, string) error
		run     func(d Deps, passwordWrap, deviceWrap string) proto.BaseResponse
	}
	inSlot := func(s *reissueStage, deviceWrap string) error {
		return keychain.SavePersonalDeviceWrappedDEK(s.store, deviceWrap)
	}
	for _, w := range []writer{
		{"dek_rotate_to_device_key", nil, func(d Deps, passwordWrap, _ string) proto.BaseResponse {
			return HandleDEKRotateToDeviceKey(d, proto.DEKRotateToDeviceKeyRequest{Password: thiefPassword, EncryptedDEKB64: passwordWrap})
		}},
		{"dek_rotate_to_device_key without a device key", func(s *reissueStage, _ string) error { return keychain.DeleteDeviceKey(s.store) },
			func(d Deps, passwordWrap, _ string) proto.BaseResponse {
				return HandleDEKRotateToDeviceKey(d, proto.DEKRotateToDeviceKeyRequest{Password: thiefPassword, EncryptedDEKB64: passwordWrap})
			}},
		{"dek_rotate_to_new_password, supplied", nil, func(d Deps, _, deviceWrap string) proto.BaseResponse {
			return HandleDEKRotateToNewPassword(d, proto.DEKRotateToNewPasswordRequest{NewPassword: "a new long password", EncryptedDEKB64: deviceWrap})
		}},
		{"dek_rotate_to_new_password, slot", inSlot, func(d Deps, _, _ string) proto.BaseResponse {
			return HandleDEKRotateToNewPassword(d, proto.DEKRotateToNewPasswordRequest{NewPassword: "a new long password"})
		}},
		{"rotate_device_key", inSlot, func(d Deps, _, _ string) proto.BaseResponse {
			return HandleRotateDeviceKey(d, proto.RotateDeviceKeyRequest{})
		}},
		{"personal_dek_adopt", func(s *reissueStage, _ string) error { return keychain.DeletePersonalDeviceWrappedDEK(s.store) },
			func(d Deps, _, deviceWrap string) proto.BaseResponse {
				return HandlePersonalDEKAdopt(d, proto.PersonalDEKAdoptRequest{DeviceWrappedDEKB64: deviceWrap})
			}},
	} {
		// A subtest each, so that one writer's failure hides no other's.
		t.Run(w.name, func(t *testing.T) {
			for _, own := range []bool{true, false} {
				s := newReissueStage(t)
				dek := thiefDEK
				if own {
					dek = s.dek
				}
				passwordWrap, deviceWrap := wrapsOf(t, s.deps, thiefPassword, deviceKey, dek)
				if w.prepare != nil {
					if err := w.prepare(s, deviceWrap); err != nil {
						t.Fatal(err)
					}
				}
				run := func() proto.BaseResponse { return w.run(s.deps, passwordWrap, deviceWrap) }
				if own {
					if response := run(); !response.Success {
						t.Errorf("the account's own DEK is refused: %+v", response)
					}
					continue
				}
				s.reads.fail = config.PersonalDEKCommitment
				s.wantRefused(t, "an unreadable commitment", errs.ErrCodeStorageFailure, run)
				s.reads.fail = ""
				s.wantRefused(t, "another DEK", errs.ErrCodeCryptoFailure, run)
			}
		})
	}
}

// Without a commitment nothing can be compared: no try is taken.
func TestReissueWithThePasswordNeedsTheCommitment(t *testing.T) {
	s := newReissueStage(t)
	f := s.passwordFields(t, reissueChallenge)
	s.open(t, f)
	if err := s.store.Delete(config.Service, config.PersonalDEKCommitment); err != nil {
		t.Fatal(err)
	}
	s.wantRefused(t, "confirm", errs.ErrCodeStorageFailure, func() proto.BaseResponse { return s.confirm(f.challenge, reissuePassword) })
	if err := testdouble.SavePersonalDEKCommitment(s.store, opReplaced, s.dek); err != nil {
		t.Fatal(err)
	}
	s.wantRefused(t, "confirm with another account's", errs.ErrCodeStorageFailure, func() proto.BaseResponse { return s.confirm(f.challenge, reissuePassword) })
	if err := testdouble.SavePersonalDEKCommitment(s.store, testdouble.AccountID, s.dek); err != nil {
		t.Fatal(err)
	}
	s.wantTry(t, f.challenge, reissuePassword, true, 5)
}

// A device whose slot was emptied by a sign-out elsewhere in the flow still
// knows the account's DEK.
func TestReissueWithThePasswordDoesNotNeedTheSlot(t *testing.T) {
	s := newReissueStage(t)
	if err := keychain.DeletePersonalDeviceWrappedDEK(s.store); err != nil {
		t.Fatal(err)
	}
	f := s.passwordFields(t, reissueChallenge)
	s.open(t, f)
	s.wantTry(t, f.challenge, reissuePassword, true, 5)
}

// The new bundle carries the commitment on, from the bundle the typed key
// opened; a device record that says otherwise refuses.
func TestReissueWithTheRecoveryKeyCarriesTheCommitment(t *testing.T) {
	s := newReissueStage(t)
	if err := s.store.Delete(config.Service, config.PersonalDEKCommitment); err != nil {
		t.Fatal(err)
	}
	request := s.withKey()
	s.wantReissued(t, "no record here", s.pair, request.ChallengeToken, HandleAuthRecoveryReissuePrepare(s.deps, request))
	if err := testdouble.SavePersonalDEKCommitment(s.store, testdouble.AccountID, bytes.Repeat([]byte{0x66}, 32)); err != nil {
		t.Fatal(err)
	}
	s.wantRefused(t, "another record here", errs.ErrCodeRecoveryKeyMismatch, func() proto.BaseResponse { return HandleAuthRecoveryReissuePrepare(s.deps, s.withKey()) })
	s.reads.fail = config.PersonalDEKCommitment
	s.wantRefused(t, "an unreadable record", errs.ErrCodeStorageFailure, func() proto.BaseResponse { return HandleAuthRecoveryReissuePrepare(s.deps, s.withKey()) })
}

func bundleCommitment(t *testing.T, recoveryKey, alias, wrapped string) string {
	t.Helper()
	wrapKey, err := recoverykey.DeriveWrapKey([]byte(recoveryKey), alias, recoverykey.Version)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := crypto.AESGCMDecryptBase64(wrapKey, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	_, _, commitment, err := recoverykey.ParseBundle(opened)
	if err != nil {
		t.Fatal(err)
	}
	return commitment
}

// A signup sets the commitment with its keys: in the bundle at once, in the
// keyring when the server accepted it, and not at all when it was dropped.
func TestSignupSetsTheCommitment(t *testing.T) {
	deps, store, first := stagedSignup(t)
	deps.ServerKeyVerifier = exactTokenVerifier{}
	typed := memguard.NewBufferFromBytes([]byte(signupRequest().Password))
	defer typed.Destroy()
	dek, response := openPasswordWrappedDEK(first.PasswordWrappedDEKB64, typed)
	if !response.Success {
		t.Fatal(response.Error)
	}
	want := keychain.PersonalDEKCommitment(first.AccountID, dek)
	retried := HandleAuthSignupPrepare(deps, signupRequest())
	if !retried.Success {
		t.Fatal(retried.Error)
	}
	for name, data := range map[string]proto.AuthSignupPrepareResponseData{"first": first, "retry": retried.Data.(proto.AuthSignupPrepareResponseData)} {
		if got := bundleCommitment(t, signupRequest().RecoveryKey, signupRequest().Alias, data.RecoveryWrappedKeeper); got != want {
			t.Errorf("%s: the bundle does not name the signup's DEK", name)
		}
	}
	if _, err := store.Get(config.Service, config.PersonalDEKCommitment); err == nil {
		t.Fatal("the commitment is active before the server accepted the signup")
	}
	if response := saveSignedSessionCode(deps, serverSessionCode(t, first.EncryptionPublicKey, "code")); !response.Success {
		t.Fatal(response.Error)
	}
	if got, err := keychain.GetPersonalDEKCommitment(store, first.AccountID); err != nil || got != want {
		t.Fatalf("after the signup: %v", err)
	}
	if _, err := store.Get(config.Service, config.PendingSignupPersonalDEKCommitment); err == nil {
		t.Fatal("the staged commitment stayed")
	}

	deps, store, first = stagedSignup(t)
	if response := HandleAuthSignupAbort(deps, proto.AuthSignupAbortRequest{PublicKey: first.PublicKey}); !response.Success {
		t.Fatal(response.Error)
	}
	if _, err := store.Get(config.Service, config.PendingSignupPersonalDEKCommitment); err == nil {
		t.Fatal("an aborted signup left its commitment")
	}
}

// A recovered device learns the DEK from the bundle the recovery key opened,
// so who restores first decides nothing.
func TestRecoverySetsTheCommitmentFromTheBundle(t *testing.T) {
	s := newRecoveryStage(t, true)
	s.deps.ServerKeyVerifier = testdouble.AlwaysOKVerifier{}
	dek := bytes.Repeat([]byte{0x77}, 32)
	want := keychain.PersonalDEKCommitment(statementAccount, dek)
	s.wrappedOld = wrapUnderStageRK24(t, recoveryBundleWith(t, s.oldKey.pair, want))
	// What another account left here.
	if err := testdouble.SavePersonalDEKCommitment(s.store, testdouble.AccountID, bytes.Repeat([]byte{0x78}, 32)); err != nil {
		t.Fatal(err)
	}
	before := s.store.Snapshot()
	data := s.prepare(t)
	if got := bundleCommitment(t, stageNewRecovery, stageAlias, data.NewWrappedKeeper); got != want {
		t.Fatal("the new bundle does not carry the commitment")
	}
	if value, _ := s.store.Get(config.Service, config.PersonalDEKCommitment); value != before[config.Service+"|"+config.PersonalDEKCommitment] {
		t.Fatal("the commitment changed before the server accepted the recovery")
	}
	if response := saveSessionCode(s.deps, serverSessionCode(t, data.NewEncryptionPublicKey, stageNewSession)); !response.Success {
		t.Fatal(response.Error)
	}
	if got, err := keychain.GetPersonalDEKCommitment(s.store, statementAccount); err != nil || got != want {
		t.Fatalf("after the recovery: %v", err)
	}
	thiefWrap, _ := wrapsOf(t, s.deps, thiefPassword, bytes.Repeat([]byte{0x44}, 32), bytes.Repeat([]byte{0x66}, 32))
	if response := HandleDEKRotateToDeviceKey(s.deps, proto.DEKRotateToDeviceKeyRequest{Password: thiefPassword, EncryptedDEKB64: thiefWrap}); response.Success {
		t.Fatal("the first restore after a recovery decides which DEK is the account's")
	}
	ownWrap, _ := wrapsOf(t, s.deps, reissuePassword, bytes.Repeat([]byte{0x44}, 32), dek)
	if response := HandleDEKRotateToDeviceKey(s.deps, proto.DEKRotateToDeviceKeyRequest{Password: reissuePassword, EncryptedDEKB64: ownWrap}); !response.Success {
		t.Fatalf("the person's own restore: %+v", response)
	}
}

func TestTheCommitmentOutlivesSignOutAndRotationButNotAReset(t *testing.T) {
	// A reset erases chat state, which must not be the developer's own.
	t.Setenv(chatstate.RootEnvVar, filepath.Join(t.TempDir(), "chat-state"))
	s := newReissueStage(t)
	s.deps.ServerKeyVerifier = testdouble.AlwaysOKVerifier{}
	has := func(step string) {
		t.Helper()
		if got, err := keychain.GetPersonalDEKCommitment(s.store, testdouble.AccountID); err != nil || got != s.commitment {
			t.Fatalf("%s: %v", step, err)
		}
	}
	if response := HandleDeviceSignout(s.deps, proto.DeviceSignoutRequest{}); !response.Success {
		t.Fatal(response.Error)
	}
	has("sign-out")
	rotated := testdouble.AccountKeysOf(newKeyPair(t), testdouble.AccountID)
	if err := keychain.StagePendingAccountKeys(s.store, rotated); err != nil {
		t.Fatal(err)
	}
	if response := saveSessionCode(s.deps, serverSessionCode(t, rotated.EncryptionPublicKey, "code")); !response.Success {
		t.Fatal(response.Error)
	}
	has("a rotation")
	HandleResetDeviceIdentity(s.deps, proto.ResetDeviceIdentityRequest{})
	if _, err := s.store.Get(config.Service, config.PersonalDEKCommitment); err == nil {
		t.Fatal("a reset left the commitment")
	}
}

// A promotion that stopped before its last item still is a signup: the sign-in
// finishes it, and there is no rotation to resume.
func TestReissueNamesAStoppedSignupAsASignup(t *testing.T) {
	deps, store, first := stagedSignup(t)
	for _, item := range [][2]string{
		{config.PendingDragPassKeeperEncryptionPrivateKey, config.DragPassKeeperEncryptionPrivateKey},
		{config.PendingDragPassKeeperEncryptionPublicKey, config.DragPassKeeperEncryptionPublicKey},
		{config.PendingDragPassKeeperPublicKey, config.DragPassKeeperPublicKey},
	} {
		value, err := store.Get(config.Service, item[0])
		if err == nil {
			err = store.Set(config.Service, item[1], value)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	before := store.Snapshot()
	pair := &crypto.KeyPair{PublicKey: first.PublicKey}
	response := HandleAuthRecoveryReissuePrepare(deps, recoveryBasisRequest(first.AccountID, pair, pair, first.RecoveryWrappedKeeper, signupRequest().RecoveryKey, reissueNow))
	assertRefused(t, response, errs.ErrCodeAccountKeyStaged, "a reissue while a signup's promotion is stopped")
	assertSnapshot(t, store, before, "a refused reissue")
}

// A bundle written from public keys alone, with a request signed for it.
func TestReissueRefusesABundleOfForgedPrivateKeys(t *testing.T) {
	s := newReissueStage(t)
	encryption := testdouble.EncryptionPairOf(s.pair.PublicKey)
	forgedSigning := cryptotest.ForgedPrivateKeyPEM(t, s.pair.PublicKey, 3)
	forgedEncryption := cryptotest.ForgedPrivateKeyPEM(t, encryption.PublicKey, 3)
	for name, keys := range map[string][2]string{
		"both":           {forgedSigning, forgedEncryption},
		"the signing":    {forgedSigning, encryption.PrivateKey},
		"the encryption": {s.pair.PrivateKey, forgedEncryption},
	} {
		plaintext, err := recoverykey.BuildBundle([]byte(keys[0]), []byte(keys[1]), s.commitment)
		if err != nil {
			t.Fatal(err)
		}
		wrapped := bundleUnder(t, reissueOldKey, reissueAlias, string(plaintext))
		s.wantRefused(t, name, errs.ErrCodeRecoveryKeyMismatch, func() proto.BaseResponse {
			return HandleAuthRecoveryReissuePrepare(s.deps, recoveryBasisRequest(testdouble.AccountID, s.pair, s.pair, wrapped, reissueOldKey, reissueNow))
		})
	}
}

func TestArchiveRotationRefusesAForgedPrivateKey(t *testing.T) {
	pair := newKeyPair(t)
	forged := cryptotest.ForgedPrivateKeyPEM(t, pair.PublicKey, 3)
	if block, _ := pem.Decode([]byte(forged)); block == nil {
		t.Fatal("no PEM")
	}
	if _, err := parseRotationPrivate([]byte(forged)); err == nil {
		t.Fatal("a key made from the public key was accepted")
	}
	if _, err := parseRotationPrivate([]byte(pair.PrivateKey)); err != nil {
		t.Fatalf("the real key: %v", err)
	}
}

// The command says when its request took the place of another one.
func TestReissueConfirmationTellsThatItReplacedARequest(t *testing.T) {
	read := func(s *reissueStage) int64 {
		t.Helper()
		response := HandleAccountCommand(s.deps, proto.AccountCommandRequest{Op: proto.AccountCommandReissueRead})
		if !response.Success {
			t.Fatalf("read: %+v", response)
		}
		return response.Data.(proto.AccountCommandReissueReadData).ReplacedOpenedAt
	}
	for name, c := range map[string]struct {
		between func(*reissueStage, reissueFields)
		want    int64
	}{
		"waiting":   {func(*reissueStage, reissueFields) {}, reissueNow + 10},
		"confirmed": {func(s *reissueStage, f reissueFields) { s.wantTry(t, f.challenge, reissuePassword, true, 5) }, reissueNow + 10},
		"cancelled": {func(s *reissueStage, f reissueFields) {
			HandleAccountCommand(s.deps, proto.AccountCommandRequest{Op: proto.AccountCommandReissueCancel, ChallengeID: f.challenge})
		}, 0},
		"used": {func(s *reissueStage, f reissueFields) {
			s.wantTry(t, f.challenge, reissuePassword, true, 5)
			if response := HandleAuthRecoveryReissuePrepare(s.deps, s.withPassword(f)); !response.Success {
				t.Fatalf("prepare: %+v", response)
			}
		}, 0},
		"expired": {func(s *reissueStage, f reissueFields) { s.now = s.now.Add(900e9) }, 0},
	} {
		s := newReissueStage(t)
		first := s.passwordFields(t, reissueChallenge)
		s.open(t, first)
		if got := read(s); got != 0 {
			t.Fatalf("%s: the first request replaced one of %d", name, got)
		}
		c.between(s, first)
		second := s.passwordFields(t, reissueChallenge2)
		second.issued, second.expires = s.now.Unix(), s.now.Unix()+900
		s.open(t, second)
		s.open(t, second)
		if got := read(s); got != c.want {
			t.Errorf("%s: replaced = %d, want %d", name, got, c.want)
		}
	}
}
