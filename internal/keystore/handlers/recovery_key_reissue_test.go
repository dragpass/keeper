package handlers

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/recoverykey"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

const (
	reissueAlias      = "alice"
	reissueOldKey     = "TEST-KEYT-ESTK-EYTE-STKE-Y234"
	reissueNewKey     = "ZYXW-VUTS-RQPN-MLKJ-HGFE-DCBA"
	reissuePassword   = "correct horse battery staple"
	reissueNow        = int64(1_800_000_000)
	reissueChallenge  = "77777777-7777-4777-8777-777777777777"
	reissueChallenge2 = "88888888-8888-4888-8888-888888888888"
)

// reissueFields are the fields of a request as the server writes them.
type reissueFields struct {
	challenge, basis, account, accountKey, bundleKey, wrapped, version, password string
	issued, expires                                                              int64
}

func (f reissueFields) token() string {
	return "dragpass.recoverykeyreissuerequest|1|" + strings.Join([]string{
		f.challenge, f.basis, f.account, f.accountKey, f.bundleKey, f.wrapped, f.version, f.password,
		strconv.FormatInt(f.issued, 10), strconv.FormatInt(f.expires, 10),
	}, "|")
}

// recoveryBasisRequest is the App's request of the recovery key basis for the
// account whose active key is active and whose stored bundle is wrapped and was
// made while bundleKey was active.
func recoveryBasisRequest(account string, active, bundleKey *crypto.KeyPair, wrapped, currentKey string, issued int64) proto.AuthRecoveryReissuePrepareRequest {
	token := reissueFields{
		challenge: reissueChallenge, basis: "recovery_key", account: account,
		accountKey: stagedFingerprint(active), bundleKey: stagedFingerprint(bundleKey),
		wrapped: proto.RecoveryWrappedKeeperHash(wrapped), version: "1", password: "-", issued: issued, expires: issued + 900,
	}.token()
	return proto.AuthRecoveryReissuePrepareRequest{
		ChallengeToken: token, Signature: serverSigned(token), ServerKeyVersion: 1,
		NewRecoveryKey: reissueNewKey, CurrentRecoveryKey: currentKey, WrappedKeeperB64: wrapped,
	}
}

// bundleUnder wraps a bundle plaintext as the stored recovery_wrapped_keeper.
func bundleUnder(t *testing.T, recoveryKey, alias, plaintext string) string {
	t.Helper()
	wrapKey, err := recoverykey.DeriveWrapKey([]byte(recoveryKey), alias, recoverykey.Version)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := crypto.AESGCMEncryptBase64(rand.Reader, wrapKey, []byte(plaintext))
	if err != nil {
		t.Fatal(err)
	}
	return wrapped
}

func newKeyPair(t *testing.T) *crypto.KeyPair {
	t.Helper()
	pair, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

// reissueStage is a signed-in device whose account RK24 is reissueOldKey and
// whose password is reissuePassword.
type reissueStage struct {
	deps         Deps
	log          *testdouble.MemoryLogger
	store        *testdouble.MemorySecretStore
	reads        *readRecorder
	now          time.Time
	pair         *crypto.KeyPair
	wrapped      string
	encryptedDEK string
	dek          []byte
	commitment   string
}

// readRecorder remembers which items were read.
type readRecorder struct {
	*testdouble.MemorySecretStore
	items []string
	fail  string
}

func (r *readRecorder) Get(service, account string) (string, error) {
	r.items = append(r.items, account)
	if account == r.fail {
		return "", errors.New("keyring unavailable")
	}
	return r.MemorySecretStore.Get(service, account)
}

func (r *readRecorder) readAnAccountKey() bool {
	for _, item := range r.items {
		if item == config.DragPassKeeperPrivateKey || item == config.DragPassKeeperEncryptionPrivateKey {
			return true
		}
	}
	return false
}

func newReissueStage(t *testing.T) *reissueStage {
	t.Helper()
	deps, log, store := newTestDeps(t)
	s := &reissueStage{log: log, store: store, reads: &readRecorder{MemorySecretStore: store}, now: time.Unix(reissueNow+10, 0), pair: newKeyPair(t)}
	deps.Store = s.reads
	deps.ServerKeyVerifier = exactTokenVerifier{}
	deps.Clock = func() time.Time { return s.now }
	deps.RecoveryReissueConfirmations = NewRecoveryReissueConfirmationStore()
	s.deps = deps
	setKeychainDeviceKey(t, store, bytes.Repeat([]byte{0x31}, 32))
	dek := signupDEKForTest(deps, reissuePassword)
	if !dek.Success {
		t.Fatalf("DEK: %s", dek.Error)
	}
	data := dek.Data.(proto.DEKGenerateAndWrapDualResponseData)
	s.encryptedDEK = data.PasswordWrappedDEKB64
	var openErr error
	s.dek, openErr = unwrapDeviceWrappedDEK(bytes.Repeat([]byte{0x31}, 32), data.DeviceWrappedDEKB64)
	s.commitment = keychain.PersonalDEKCommitment(testdouble.AccountID, s.dek)
	_, _, bindErr := keychain.SetAccountBinding(store, testdouble.AccountID, reissueAlias, true)
	if err := errors.Join(openErr, bindErr, testdouble.SavePersonalDEKCommitment(store, testdouble.AccountID, s.dek), keychain.SavePersonalDeviceWrappedDEK(store, data.DeviceWrappedDEKB64),
		testdouble.SaveActiveAccountKeys(store, s.pair, testdouble.AccountID)); err != nil {
		t.Fatal(err)
	}
	s.wrapped = bundleUnder(t, reissueOldKey, reissueAlias, s.bundle(t, s.pair))
	return s
}

// bundle is the plaintext a recovery bundle of this account has.
func (s *reissueStage) bundle(t *testing.T, signing *crypto.KeyPair) string {
	t.Helper()
	return recoveryBundleWith(t, signing, s.commitment)
}

func (s *reissueStage) withKey() proto.AuthRecoveryReissuePrepareRequest {
	return recoveryBasisRequest(testdouble.AccountID, s.pair, s.pair, s.wrapped, reissueOldKey, reissueNow)
}

func (s *reissueStage) passwordFields(t *testing.T, challenge string) reissueFields {
	t.Helper()
	hash, err := proto.PasswordWrapHash(s.encryptedDEK)
	if err != nil {
		t.Fatal(err)
	}
	return reissueFields{
		challenge: challenge, basis: "password", account: testdouble.AccountID, accountKey: stagedFingerprint(s.pair), bundleKey: "-",
		wrapped: proto.RecoveryWrappedKeeperHash(s.wrapped), version: "-", password: hash, issued: reissueNow, expires: reissueNow + 900,
	}
}

func (s *reissueStage) openRequest(f reissueFields) proto.RecoveryReissueConfirmationOpenRequest {
	return proto.RecoveryReissueConfirmationOpenRequest{ChallengeToken: f.token(), Signature: serverSigned(f.token()), EncryptedDEKB64: s.encryptedDEK}
}

func (s *reissueStage) open(t *testing.T, f reissueFields) {
	t.Helper()
	response := HandleAuthRecoveryReissueConfirmationOpen(s.deps, s.openRequest(f))
	if !response.Success || response.Data.(proto.RecoveryReissueConfirmationOpenResponseData).ExpiresAtMs != f.expires*1000 {
		t.Fatalf("open: %+v", response)
	}
}

func (s *reissueStage) withPassword(f reissueFields) proto.AuthRecoveryReissuePrepareRequest {
	return proto.AuthRecoveryReissuePrepareRequest{ChallengeToken: f.token(), Signature: serverSigned(f.token()), NewRecoveryKey: reissueNewKey}
}

func (s *reissueStage) confirm(challenge, password string) proto.BaseResponse {
	return HandleAccountCommand(s.deps, proto.AccountCommandRequest{Op: proto.AccountCommandReissueConfirm, ChallengeID: challenge, Password: []byte(password)})
}

func (s *reissueStage) wantTry(t *testing.T, challenge, password string, confirmed bool, left int) {
	t.Helper()
	response := s.confirm(challenge, password)
	if want := (proto.AccountCommandReissueConfirmData{Confirmed: confirmed, TriesLeft: left}); !response.Success || response.Data != want {
		t.Fatalf("confirm: %+v, want %+v", response, want)
	}
}

func (s *reissueStage) wantState(t *testing.T, challenge, state string) {
	t.Helper()
	response := HandleAuthRecoveryReissueConfirmationResult(s.deps, proto.RecoveryReissueConfirmationResultRequest{ChallengeID: challenge})
	if want := (proto.RecoveryReissueConfirmationResultResponseData{State: state}); !response.Success || response.Data != want {
		t.Fatalf("result: %+v, want %s", response, state)
	}
}

// wantRefused runs one call and checks everything a refusal owes: the code, no
// account key read, the keyring as it was, and no secret in the answer or log.
func (s *reissueStage) wantRefused(t *testing.T, name string, code errs.ErrorCode, run func() proto.BaseResponse) {
	t.Helper()
	before := s.store.Snapshot()
	s.reads.items = nil
	response := run()
	if response.Success || response.ErrorCode != string(code) || response.Data != nil {
		t.Errorf("%s: success=%v code=%q (%s), want %s", name, response.Success, response.ErrorCode, response.Error, code)
	}
	if s.reads.readAnAccountKey() {
		t.Errorf("%s: an account private key was read", name)
	}
	assertSnapshot(t, s.store, before, name)
	s.wantNoSecret(t, name, response)
}

func (s *reissueStage) wantNoSecret(t *testing.T, name string, response proto.BaseResponse) {
	t.Helper()
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	seed, _, err := recoverykey.Derive([]byte(reissueOldKey), reissueAlias, recoverykey.Version)
	if err != nil {
		t.Fatal(err)
	}
	logged := []string{
		reissueOldKey, strings.ReplaceAll(reissueOldKey, "-", ""), reissueNewKey, strings.ReplaceAll(reissueNewKey, "-", ""),
		reissuePassword, "PRIVATE KEY", s.wrapped, s.encryptedDEK, seed,
		proto.RecoveryWrappedKeeperHash(s.wrapped), proto.RecoveryWrappedKeeperHash(seed),
	}
	for i, secret := range logged {
		if s.log.Contains(secret) {
			t.Errorf("%s: a log line carries secret %d", name, i)
		}
		// The seeds are the App's to send; everything else stays here.
		if secret != seed && strings.Contains(string(encoded), secret) {
			t.Errorf("%s: the answer carries secret %d", name, i)
		}
	}
}

// wantReissued checks that the answer holds both active keys under the new
// RK24 and the statement the server verifies.
func (s *reissueStage) wantReissued(t *testing.T, name string, active *crypto.KeyPair, token string, response proto.BaseResponse) proto.AuthRecoveryReissuePrepareResponseData {
	t.Helper()
	if !response.Success {
		t.Fatalf("%s: %+v", name, response)
	}
	data := response.Data.(proto.AuthRecoveryReissuePrepareResponseData)
	seed, wrapKey, err := recoverykey.Derive([]byte(reissueNewKey), reissueAlias, data.RecoveryKeyVersion)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := crypto.AESGCMDecryptBase64(wrapKey, data.RecoveryWrappedKeeper)
	if err != nil {
		t.Fatal(err)
	}
	if string(opened) != s.bundle(t, active) || data.RecoveryAuthSeed != seed {
		t.Fatalf("%s: the new bundle is not the active keys under the new recovery key", name)
	}
	request, err := proto.ParseRecoveryKeyReissueRequest(token)
	if err != nil {
		t.Fatal(err)
	}
	statement := proto.RecoveryKeyReissueCanonical(request, data.RecoveryKeyVersion, data.RecoveryAuthSeed, data.RecoveryWrappedKeeper)
	if !strings.HasPrefix(statement, "dragpass.recoverykeyreissue|2|") || !verifiesWith(t, active.PublicKey, statement, data.KeyProofSignature) {
		t.Fatalf("%s: the statement is not signed by the active key", name)
	}
	s.wantNoSecret(t, name, response)
	return data
}

func TestReissueWithTheCurrentRecoveryKeyWrapsBothActiveKeys(t *testing.T) {
	s := newReissueStage(t)
	before := s.store.Snapshot()
	request := s.withKey()
	data := s.wantReissued(t, "current", s.pair, request.ChallengeToken, HandleAuthRecoveryReissuePrepare(s.deps, request))
	oldSeed, _, err := recoverykey.Derive([]byte(reissueOldKey), reissueAlias, recoverykey.Version)
	if err != nil || data.CurrentRecoveryAuthSeed != oldSeed {
		t.Fatalf("current_recovery_auth_seed is not the typed key's (%v)", err)
	}
	assertSnapshot(t, s.store, before, "a re-issue")

	request = s.withKey()
	request.CurrentRecoveryKey = " test keyt estk-eyte-stke-y234 "
	if response := HandleAuthRecoveryReissuePrepare(s.deps, request); !response.Success {
		t.Fatalf("the key typed in another way: %+v", response)
	}
}

func TestReissueWithoutProofReadsNoAccountKey(t *testing.T) {
	s := newReissueStage(t)
	other, attackerPair := newKeyPair(t), newKeyPair(t)
	edit := func(change func(*reissueFields, *proto.AuthRecoveryReissuePrepareRequest)) proto.AuthRecoveryReissuePrepareRequest {
		request := s.withKey()
		f := reissueFields{
			challenge: reissueChallenge, basis: "recovery_key", account: testdouble.AccountID, accountKey: stagedFingerprint(s.pair),
			bundleKey: stagedFingerprint(s.pair), wrapped: proto.RecoveryWrappedKeeperHash(s.wrapped), version: "1", password: "-",
			issued: reissueNow, expires: reissueNow + 900,
		}
		change(&f, &request)
		if request.ChallengeToken = f.token(); request.Signature != "forged" {
			request.Signature = serverSigned(f.token())
		}
		return request
	}
	// A bundle of the caller's making, with the request signed for its hash.
	signedFor := func(wrapped string) proto.AuthRecoveryReissuePrepareRequest {
		return edit(func(f *reissueFields, r *proto.AuthRecoveryReissuePrepareRequest) {
			f.wrapped, r.WrappedKeeperB64 = proto.RecoveryWrappedKeeperHash(wrapped), wrapped
		})
	}
	encryptionOfAnother, err := recoverykey.BuildBundle([]byte(s.pair.PrivateKey), []byte(testdouble.EncryptionPairOf(other.PublicKey).PrivateKey), s.commitment)
	if err != nil {
		t.Fatal(err)
	}
	signingOfAnother, err := recoverykey.BuildBundle([]byte(other.PrivateKey), []byte(testdouble.EncryptionPairOf(s.pair.PublicKey).PrivateKey), s.commitment)
	if err != nil {
		t.Fatal(err)
	}
	type request = proto.AuthRecoveryReissuePrepareRequest
	unsigned := s.withKey()
	unsigned.Signature = ""
	for _, c := range []struct {
		name    string
		code    errs.ErrorCode
		request request
	}{
		{"the old request shape", errs.ErrCodeValidation, request{NewRecoveryKey: reissueNewKey}},
		{"no signature", errs.ErrCodeValidation, unsigned},
		{"a wrong signature", errs.ErrCodeCryptoFailure, edit(func(_ *reissueFields, r *request) { r.Signature = "forged" })},
		{"an expired request", errs.ErrCodeValidation, edit(func(f *reissueFields, _ *request) { f.issued, f.expires = reissueNow-890, reissueNow+10 })},
		{"a future request", errs.ErrCodeValidation, edit(func(f *reissueFields, _ *request) { f.issued, f.expires = reissueNow+16, reissueNow+900 })},
		{"another account", errs.ErrCodeValidation, edit(func(f *reissueFields, _ *request) { f.account = opReplaced })},
		{"another account key", errs.ErrCodeValidation, edit(func(f *reissueFields, _ *request) {
			f.accountKey, f.bundleKey = stagedFingerprint(other), stagedFingerprint(other)
		})},
		{"a bundle that does not match the hash", errs.ErrCodeValidation, edit(func(_ *reissueFields, r *request) {
			r.WrappedKeeperB64 = bundleUnder(t, reissueOldKey, reissueAlias, s.bundle(t, s.pair))
		})},
		{"a short new key", errs.ErrCodeValidation, edit(func(_ *reissueFields, r *request) { r.NewRecoveryKey = "ZYXW" })},
		{"a new key with another alphabet", errs.ErrCodeValidation, edit(func(_ *reissueFields, r *request) { r.NewRecoveryKey = strings.Repeat("0", 24) })},
		{"a short current key", errs.ErrCodeValidation, edit(func(_ *reissueFields, r *request) { r.CurrentRecoveryKey = "TEST" })},
		{"a wrong current key", errs.ErrCodeRecoveryKeyMismatch, edit(func(_ *reissueFields, r *request) { r.CurrentRecoveryKey = "TEST-KEYT-ESTK-EYTE-STKE-Y235" })},
		{"other keys under a key of the caller's choice", errs.ErrCodeRecoveryKeyMismatch, signedFor(bundleUnder(t, reissueOldKey, reissueAlias, s.bundle(t, attackerPair)))},
		{"only the signing key", errs.ErrCodeRecoveryKeyMismatch, signedFor(bundleUnder(t, reissueOldKey, reissueAlias, string(encryptionOfAnother)))},
		{"only the encryption key", errs.ErrCodeRecoveryKeyMismatch, signedFor(bundleUnder(t, reissueOldKey, reissueAlias, string(signingOfAnother)))},
		{"the signing key alone as PEM", errs.ErrCodeRecoveryKeyMismatch, signedFor(bundleUnder(t, reissueOldKey, reissueAlias, s.pair.PrivateKey))},
		{"a bundle that is no ciphertext", errs.ErrCodeRecoveryKeyMismatch, signedFor("AAAA")},
		{"the password basis without a confirmation", errs.ErrCodeNotFound, s.withPassword(s.passwordFields(t, reissueChallenge))},
	} {
		s.wantRefused(t, c.name, c.code, func() proto.BaseResponse { return HandleAuthRecoveryReissuePrepare(s.deps, c.request) })
	}

	s.reads.fail = config.DragPassKeeperPublicKey
	s.wantRefused(t, "a failed read", errs.ErrCodeStorageFailure, func() proto.BaseResponse { return HandleAuthRecoveryReissuePrepare(s.deps, s.withKey()) })
	s.reads.fail = ""
	if _, _, err := keychain.SignOutAccountBinding(s.store); err != nil {
		t.Fatal(err)
	}
	s.wantRefused(t, "a signed-out device", errs.ErrCodeValidation, func() proto.BaseResponse { return HandleAuthRecoveryReissuePrepare(s.deps, s.withKey()) })
}

// After an account key rotation the stored bundle holds the keys from before
// the last re-issue, and the RK24 that opens it is still the current one.
func TestReissueAfterRotationsTakesTheRecoveryKeyFromBefore(t *testing.T) {
	s := newReissueStage(t)
	former := s.pair
	for rotation := 1; rotation <= 2; rotation++ {
		active := newKeyPair(t)
		if err := keychain.StagePendingAccountKeys(s.store, testdouble.AccountKeysOf(active, testdouble.AccountID)); err != nil {
			t.Fatal(err)
		}
		if promoted, err := keychain.PromotePendingKeypair(s.store); err != nil || !promoted {
			t.Fatalf("promote: %v %v", promoted, err)
		}
		before := s.store.Snapshot()
		request := recoveryBasisRequest(testdouble.AccountID, active, former, s.wrapped, reissueOldKey, reissueNow)
		s.wantReissued(t, strconv.Itoa(rotation)+" rotations", active, request.ChallengeToken, HandleAuthRecoveryReissuePrepare(s.deps, request))
		assertSnapshot(t, s.store, before, "a re-issue after a rotation")

		for name, refused := range map[string]proto.AuthRecoveryReissuePrepareRequest{
			"a wrong key":             recoveryBasisRequest(testdouble.AccountID, active, former, s.wrapped, "TEST-KEYT-ESTK-EYTE-STKE-Y235", reissueNow),
			"another former key":      recoveryBasisRequest(testdouble.AccountID, active, newKeyPair(t), s.wrapped, reissueOldKey, reissueNow),
			"named as the active one": recoveryBasisRequest(testdouble.AccountID, active, active, s.wrapped, reissueOldKey, reissueNow),
		} {
			s.wantRefused(t, name, errs.ErrCodeRecoveryKeyMismatch, func() proto.BaseResponse { return HandleAuthRecoveryReissuePrepare(s.deps, refused) })
		}
	}
}

func TestReissueRequestsAreRefusedWhileAccountKeysAreStaged(t *testing.T) {
	staged := testdouble.AccountKeysOf(newKeyPair(t), testdouble.AccountID)
	for name, c := range map[string]struct {
		stage func(keychain.SecretStore) error
		code  errs.ErrorCode
	}{
		"a recovery": {func(store keychain.SecretStore) error { return keychain.StagePendingRecoveryKeypair(store, staged) }, errs.ErrCodeAccountKeyStaged},
		"a rotation": {func(store keychain.SecretStore) error { return keychain.StagePendingAccountKeys(store, staged) }, errs.ErrCodeAccountKeyRotationPending},
	} {
		s := newReissueStage(t)
		if err := c.stage(s.store); err != nil {
			t.Fatal(err)
		}
		f := s.passwordFields(t, reissueChallenge)
		s.wantRefused(t, name+": prepare", c.code, func() proto.BaseResponse { return HandleAuthRecoveryReissuePrepare(s.deps, s.withKey()) })
		s.wantRefused(t, name+": prepare with the password", c.code, func() proto.BaseResponse { return HandleAuthRecoveryReissuePrepare(s.deps, s.withPassword(f)) })
		s.wantRefused(t, name+": open", c.code, func() proto.BaseResponse { return HandleAuthRecoveryReissueConfirmationOpen(s.deps, s.openRequest(f)) })
	}
}

// The server signs a re-issue request with the key it signs challenges with,
// so no other action may sign or accept one, and a re-issue takes no request
// of another kind.
func TestEveryOtherActionRefusesARecoveryKeyReissueRequest(t *testing.T) {
	s := newOperatorStage(t)
	token := strings.Replace(newReissueStage(t).passwordFields(t, reissueChallenge).token(), testdouble.AccountID, opAccount, 1)
	actions := serverTokenActions(s)
	actions["operator_recovery_proof_open"] = func(token string) proto.BaseResponse {
		return HandleOperatorRecoveryProofOpen(s.deps, proto.OperatorRecoveryProofOpenRequest{ChallengeToken: token, Signature: "sig"})
	}
	for _, version := range []string{"1", "2"} {
		request := strings.Replace(token, "request|1|", "request|"+version+"|", 1)
		for name, run := range actions {
			before := s.store.Snapshot()
			response := run(request)
			named := name == "operator_recovery_proof_open" || strings.Contains(response.Error, "recovery key re-issue")
			if response.Success || response.ErrorCode != string(errs.ErrCodeValidation) || !named {
				t.Errorf("%s with version %s: %+v", name, version, response)
			}
			assertSnapshot(t, s.store, before, name)
		}
		if proto.ValidateChallengeOrServerRequest(request) == nil {
			t.Errorf("version %s has the form of a request an account key signs", version)
		}
	}
	r := newReissueStage(t)
	r.deps.ServerKeyVerifier = testdouble.AlwaysOKVerifier{}
	for _, other := range []string{reissueChallenge, "dragpass.operatorhandoff|1|x", s.fields(t, "start").token()} {
		request := r.withKey()
		request.ChallengeToken = other
		r.wantRefused(t, "a token of another kind", errs.ErrCodeValidation, func() proto.BaseResponse { return HandleAuthRecoveryReissuePrepare(r.deps, request) })
	}
}

func TestReissueWithThePasswordGivesTheKeysOnce(t *testing.T) {
	s := newReissueStage(t)
	before := s.store.Snapshot()
	f := s.passwordFields(t, reissueChallenge)
	prepare := func() proto.BaseResponse { return HandleAuthRecoveryReissuePrepare(s.deps, s.withPassword(f)) }
	s.open(t, f)
	s.wantState(t, f.challenge, "waiting")
	s.wantRefused(t, "waiting", errs.ErrCodeNotFound, prepare)

	read := HandleAccountCommand(s.deps, proto.AccountCommandRequest{Op: proto.AccountCommandReissueRead})
	if want := (proto.AccountCommandReissueReadData{ChallengeToken: f.token(), Alias: reissueAlias}); !read.Success || read.Data != want {
		t.Fatalf("read: %+v", read)
	}
	s.wantTry(t, f.challenge, "not the password", false, 4)
	s.wantRefused(t, "after a wrong password", errs.ErrCodeNotFound, prepare)
	s.wantTry(t, f.challenge, reissuePassword, true, 4)
	s.wantState(t, f.challenge, "confirmed")
	s.wantState(t, f.challenge, "confirmed")
	s.wantRefused(t, "a second answer", errs.ErrCodeNotFound, func() proto.BaseResponse { return s.confirm(f.challenge, reissuePassword) })

	another := f
	another.challenge = reissueChallenge2
	s.wantRefused(t, "another request", errs.ErrCodeNotFound, func() proto.BaseResponse {
		return HandleAuthRecoveryReissuePrepare(s.deps, s.withPassword(another))
	})
	malformed := s.withPassword(f)
	malformed.NewRecoveryKey = "ZYXW"
	s.wantRefused(t, "a malformed new key", errs.ErrCodeValidation, func() proto.BaseResponse { return HandleAuthRecoveryReissuePrepare(s.deps, malformed) })

	data := s.wantReissued(t, "password", s.pair, f.token(), prepare())
	if data.CurrentRecoveryAuthSeed != "" {
		t.Fatal("the password basis answers a seed of a key nobody typed")
	}
	s.wantRefused(t, "a second use", errs.ErrCodeNotFound, prepare)
	s.wantRefused(t, "opening a used request", errs.ErrCodeValidation, func() proto.BaseResponse {
		return HandleAuthRecoveryReissueConfirmationOpen(s.deps, s.openRequest(f))
	})
	assertSnapshot(t, s.store, before, "a re-issue with the password")
}

func TestReissueConfirmationEndsAfterFiveWrongPasswords(t *testing.T) {
	s := newReissueStage(t)
	f := s.passwordFields(t, reissueChallenge)
	s.open(t, f)
	for left, password := range []string{"e", strings.Repeat("x", passwordMaxBytes+1), ""} {
		s.wantTry(t, f.challenge, password, false, 4-left)
	}
	// Opening the same request again gives no new tries.
	s.open(t, f)
	s.wantTry(t, f.challenge, "d", false, 1)
	s.wantTry(t, f.challenge, reissuePassword+" ", false, 0)
	s.wantState(t, f.challenge, "cancelled")
	s.wantRefused(t, "the right password after five", errs.ErrCodeNotFound, func() proto.BaseResponse { return s.confirm(f.challenge, reissuePassword) })
	s.wantRefused(t, "opening it again", errs.ErrCodeValidation, func() proto.BaseResponse {
		return HandleAuthRecoveryReissueConfirmationOpen(s.deps, s.openRequest(f))
	})
	s.wantRefused(t, "the keys", errs.ErrCodeNotFound, func() proto.BaseResponse { return HandleAuthRecoveryReissuePrepare(s.deps, s.withPassword(f)) })
}

// Somebody with a session can store a wrap of their own. Their password opens
// it, but the DEK inside is not the account's.
func TestReissueConfirmationRefusesAWrapOfAnotherDEK(t *testing.T) {
	s := newReissueStage(t)
	s.encryptedDEK = passwordWrappedDEK(t, "password of a thief")
	f := s.passwordFields(t, reissueChallenge)
	s.open(t, f)
	s.wantTry(t, f.challenge, "password of a thief", false, 4)
	s.wantState(t, f.challenge, "waiting")
}

func TestReissueConfirmationCancelledReplacedExpiredAndRestarted(t *testing.T) {
	s := newReissueStage(t)
	first, second := s.passwordFields(t, reissueChallenge), s.passwordFields(t, reissueChallenge2)
	command := func(op, challenge string) proto.BaseResponse {
		return HandleAccountCommand(s.deps, proto.AccountCommandRequest{Op: op, ChallengeID: challenge})
	}
	result := func(challenge string) func() proto.BaseResponse {
		return func() proto.BaseResponse {
			return HandleAuthRecoveryReissueConfirmationResult(s.deps, proto.RecoveryReissueConfirmationResultRequest{ChallengeID: challenge})
		}
	}
	s.wantRefused(t, "nothing open", errs.ErrCodeNotFound, func() proto.BaseResponse { return command(proto.AccountCommandReissueRead, "") })

	// The latest wins, and the older one does not come back with new tries.
	s.open(t, first)
	s.open(t, second)
	s.wantRefused(t, "result of the replaced request", errs.ErrCodeNotFound, result(first.challenge))
	s.wantRefused(t, "answer to the replaced request", errs.ErrCodeNotFound, func() proto.BaseResponse { return s.confirm(first.challenge, reissuePassword) })
	s.wantRefused(t, "opening the replaced request", errs.ErrCodeValidation, func() proto.BaseResponse {
		return HandleAuthRecoveryReissueConfirmationOpen(s.deps, s.openRequest(first))
	})
	s.wantState(t, second.challenge, "waiting")

	s.wantRefused(t, "cancel of another", errs.ErrCodeNotFound, func() proto.BaseResponse { return command(proto.AccountCommandReissueCancel, first.challenge) })
	if response := command(proto.AccountCommandReissueCancel, second.challenge); !response.Success {
		t.Fatalf("cancel: %+v", response)
	}
	s.wantState(t, second.challenge, "cancelled")
	s.wantRefused(t, "an unknown operation", errs.ErrCodeValidation, func() proto.BaseResponse { return command("sign", second.challenge) })

	for _, confirmed := range []bool{false, true} {
		s = newReissueStage(t)
		f := s.passwordFields(t, reissueChallenge)
		s.open(t, f)
		if confirmed {
			s.wantTry(t, f.challenge, reissuePassword, true, 5)
		}
		s.now = time.Unix(f.expires, 0)
		s.wantState(t, f.challenge, "expired")
		s.wantRefused(t, "an answer after the end", errs.ErrCodeNotFound, func() proto.BaseResponse { return s.confirm(f.challenge, reissuePassword) })
		s.wantRefused(t, "the keys after the end", errs.ErrCodeValidation, func() proto.BaseResponse { return HandleAuthRecoveryReissuePrepare(s.deps, s.withPassword(f)) })
	}

	s = newReissueStage(t)
	f := s.passwordFields(t, reissueChallenge)
	s.open(t, f)
	s.wantTry(t, f.challenge, reissuePassword, true, 5)
	s.deps.RecoveryReissueConfirmations = NewRecoveryReissueConfirmationStore()
	s.wantRefused(t, "the keys after a restart", errs.ErrCodeNotFound, func() proto.BaseResponse { return HandleAuthRecoveryReissuePrepare(s.deps, s.withPassword(f)) })
}

func TestReissueConfirmationNeedsTheSignedInAccountAtEveryPoint(t *testing.T) {
	for name, change := range map[string]func(*reissueStage) error{
		"signed out": func(s *reissueStage) error { _, _, err := keychain.SignOutAccountBinding(s.store); return err },
		"another account": func(s *reissueStage) error {
			_, _, err := keychain.SetAccountBinding(s.store, opReplaced, "bob", true)
			return err
		},
		"another account key": func(s *reissueStage) error {
			return testdouble.SaveActiveAccountKeys(s.store, newKeyPair(t), testdouble.AccountID)
		},
	} {
		s := newReissueStage(t)
		f := s.passwordFields(t, reissueChallenge)
		s.open(t, f)
		if err := change(s); err != nil {
			t.Fatal(err)
		}
		for step, run := range map[string]func() proto.BaseResponse{
			"open": func() proto.BaseResponse { return HandleAuthRecoveryReissueConfirmationOpen(s.deps, s.openRequest(f)) },
			"read": func() proto.BaseResponse {
				return HandleAccountCommand(s.deps, proto.AccountCommandRequest{Op: proto.AccountCommandReissueRead})
			},
			"confirm": func() proto.BaseResponse { return s.confirm(f.challenge, reissuePassword) },
			"result": func() proto.BaseResponse {
				return HandleAuthRecoveryReissueConfirmationResult(s.deps, proto.RecoveryReissueConfirmationResultRequest{ChallengeID: f.challenge})
			},
		} {
			s.wantRefused(t, name+": "+step, errs.ErrCodeValidation, run)
		}
	}
}

// A device that cannot compare refuses without taking a try.
func TestReissueConfirmationReadFailureCostsNoTry(t *testing.T) {
	s := newReissueStage(t)
	f := s.passwordFields(t, reissueChallenge)
	s.open(t, f)
	for _, item := range []string{config.PersonalDEKCommitment, config.DragPassKeeperPublicKey} {
		s.reads.fail = item
		s.wantRefused(t, item, errs.ErrCodeStorageFailure, func() proto.BaseResponse { return s.confirm(f.challenge, reissuePassword) })
	}
	s.reads.fail = ""
	s.wantTry(t, f.challenge, reissuePassword, true, 5)
}

func TestReissueConfirmationOpenChecksTheRequest(t *testing.T) {
	s := newReissueStage(t)
	edit := func(change func(*reissueFields)) proto.RecoveryReissueConfirmationOpenRequest {
		f := s.passwordFields(t, reissueChallenge)
		change(&f)
		return s.openRequest(f)
	}
	forged := s.openRequest(s.passwordFields(t, reissueChallenge))
	forged.Signature = "forged"
	for _, c := range []struct {
		name    string
		code    errs.ErrorCode
		request proto.RecoveryReissueConfirmationOpenRequest
	}{
		{"a wrong signature", errs.ErrCodeCryptoFailure, forged},
		{"an expired request", errs.ErrCodeValidation, edit(func(f *reissueFields) { f.issued, f.expires = reissueNow-890, reissueNow+10 })},
		{"a future request", errs.ErrCodeValidation, edit(func(f *reissueFields) { f.issued, f.expires = reissueNow+16, reissueNow+900 })},
		{"another account", errs.ErrCodeValidation, edit(func(f *reissueFields) { f.account = opReplaced })},
		{"another wrap", errs.ErrCodeValidation, edit(func(f *reissueFields) { f.password = strings.Repeat("ab", 32) })},
	} {
		s.wantRefused(t, c.name, c.code, func() proto.BaseResponse { return HandleAuthRecoveryReissueConfirmationOpen(s.deps, c.request) })
		s.wantRefused(t, c.name+": nothing is open", errs.ErrCodeNotFound, func() proto.BaseResponse {
			return HandleAccountCommand(s.deps, proto.AccountCommandRequest{Op: proto.AccountCommandReissueRead})
		})
	}
}

// The running Keeper wipes the typed bytes it was handed.
func TestReissueConfirmationWipesThePassword(t *testing.T) {
	s := newReissueStage(t)
	f := s.passwordFields(t, reissueChallenge)
	s.open(t, f)
	for _, op := range []string{proto.AccountCommandReissueConfirm, proto.AccountCommandReissueCancel, "sign"} {
		typed := []byte(reissuePassword)
		HandleAccountCommand(s.deps, proto.AccountCommandRequest{Op: op, ChallengeID: f.challenge, Password: typed})
		if !bytes.Equal(typed, make([]byte, len(typed))) {
			t.Errorf("%s left the password in memory", op)
		}
	}
}

// The App asks for the new re-issue by this name.
func TestHandlePing_ReportsRecoveryCapabilities(t *testing.T) {
	deps, _, _ := newTestDeps(t)
	data := HandlePing(deps, proto.PingRequest{}).Data.(proto.PingResponseData)
	if len(data.RecoveryCapabilities) != 1 || data.RecoveryCapabilities[0] != "reissue_proof_v1" {
		t.Fatalf("recovery_capabilities = %v", data.RecoveryCapabilities)
	}
	data.RecoveryCapabilities[0] = "changed"
	if proto.RecoveryCapabilities[0] != "reissue_proof_v1" {
		t.Fatal("an answer shares the package's list")
	}
}

// Ctrl+C during the check of the password withdraws a confirmation.
func TestReissueConfirmationCanBeWithdrawnBeforeItsUse(t *testing.T) {
	s := newReissueStage(t)
	f := s.passwordFields(t, reissueChallenge)
	s.open(t, f)
	s.wantTry(t, f.challenge, reissuePassword, true, 5)
	if response := HandleAccountCommand(s.deps, proto.AccountCommandRequest{Op: proto.AccountCommandReissueCancel, ChallengeID: f.challenge}); !response.Success {
		t.Fatalf("cancel: %+v", response)
	}
	s.wantState(t, f.challenge, "cancelled")
	s.wantRefused(t, "the keys", errs.ErrCodeNotFound, func() proto.BaseResponse { return HandleAuthRecoveryReissuePrepare(s.deps, s.withPassword(f)) })
}
