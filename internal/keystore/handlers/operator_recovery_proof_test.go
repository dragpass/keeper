package handlers

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/recoverykey"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

const (
	opAccount    = "11111111-1111-4111-8111-111111111111"
	opReplaced   = "22222222-2222-4222-8222-222222222222"
	opAlias      = "operator-alice"
	opRecovery   = "TEST-KEYT-ESTK-EYTE-STKE-Y234"
	opIssued     = int64(1_800_000_000)
	opChallenge  = "77777777-7777-4777-8777-777777777777"
	opChallenge2 = "88888888-8888-4888-8888-888888888888"
)

var opSteps = []string{"record", "start", "complete", "generation_claim", "generation_complete"}

// operatorStage is a signed-in device whose account RK24 is opRecovery.
type operatorStage struct {
	deps    Deps
	log     *testdouble.MemoryLogger
	store   *testdouble.MemorySecretStore
	now     *time.Time
	pair    *crypto.KeyPair
	wrapped string
}

func newOperatorStage(t *testing.T) *operatorStage {
	t.Helper()
	deps, log, store := newTestDeps(t)
	now := time.Unix(opIssued+10, 0)
	deps.Clock = func() time.Time { return now }
	deps.OperatorRecoveryProofs = NewOperatorRecoveryProofStore()
	pair, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(keychain.SavePrivateKey(store, pair.PrivateKey), keychain.SavePublicKey(store, pair.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := keychain.SetAccountBinding(store, opAccount, opAlias, true); err != nil {
		t.Fatal(err)
	}
	_, wrapKey, err := recoverykey.Derive([]byte(opRecovery), opAlias, recoverykey.Version)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := crypto.AESGCMEncryptBase64(rand.Reader, wrapKey, []byte(pair.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	return &operatorStage{deps: deps, log: log, store: store, now: &now, pair: pair, wrapped: wrapped}
}

type operatorFields struct {
	challenge, step, account, derivation, replaced, generation, accountKey, verifier, wrapped string
	issued, expires                                                                           int64
}

func (s *operatorStage) fields(t *testing.T, step string) operatorFields {
	t.Helper()
	f := operatorFields{
		challenge: opChallenge, step: step, account: opAccount, derivation: opAccount, replaced: "-", generation: "-",
		accountKey: crypto.AccountKeyFingerprint([]byte(s.pair.PublicKey)), verifier: "-", wrapped: "-",
		issued: opIssued, expires: opIssued + 600,
	}
	if strings.HasPrefix(step, "generation_") {
		f.derivation, f.replaced, f.generation = opReplaced, "44444444-4444-4444-8444-444444444444", "3"
	}
	if step == "record" {
		f.wrapped = proto.OperatorRecoveryWrappedKeyHash(s.wrapped)
	} else {
		f.verifier = operatorVerifierFingerprint(t, f.derivation)
	}
	return f
}

func (f operatorFields) token() string {
	return "dragpass.operatorrecoveryproof|1|" + strings.Join([]string{
		f.challenge, f.step, "55555555-5555-4555-8555-555555555555", f.account, f.derivation,
		"33333333-3333-4333-8333-333333333333", f.replaced, f.generation, "66666666-6666-4666-8666-666666666666",
		"https://operator.example", f.accountKey, f.verifier, f.wrapped,
		strconv.FormatInt(f.issued, 10), strconv.FormatInt(f.expires, 10),
	}, "|")
}

func operatorVerifierFingerprint(t *testing.T, account string) string {
	t.Helper()
	public, _ := operatorSign(t, opRecovery, account, "")
	fingerprint, err := proto.OperatorRecoveryVerifierFingerprint(public)
	if err != nil {
		t.Fatal(err)
	}
	return fingerprint
}

// operatorSign does what the terminal command does with the typed key.
func operatorSign(t *testing.T, recoveryKey, account, token string) (publicKeyB64, proofB64 string) {
	t.Helper()
	if err := recoverykey.WithOperatorProofKey([]byte(recoveryKey), account, func(key []byte) error {
		publicKeyB64 = base64.StdEncoding.EncodeToString(ed25519.PrivateKey(key).Public().(ed25519.PublicKey))
		proofB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(token)))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return publicKeyB64, proofB64
}

func (s *operatorStage) openRequest(f operatorFields) proto.OperatorRecoveryProofOpenRequest {
	request := proto.OperatorRecoveryProofOpenRequest{ChallengeToken: f.token(), Signature: "sig", ServerKeyVersion: 1}
	if f.step == "record" {
		request.WrappedKeeperB64 = s.wrapped
	}
	return request
}

func (s *operatorStage) open(t *testing.T, f operatorFields) {
	t.Helper()
	response := HandleOperatorRecoveryProofOpen(s.deps, s.openRequest(f))
	if !response.Success {
		t.Fatalf("open %s: %+v", f.step, response)
	}
	if got := response.Data.(proto.OperatorRecoveryProofOpenResponseData).ExpiresAtMs; got != f.expires*1000 {
		t.Fatalf("expires_at_ms = %d", got)
	}
}

func (s *operatorStage) command(request proto.OperatorCommandRequest) proto.BaseResponse {
	return HandleOperatorCommand(s.deps, request)
}

func (s *operatorStage) complete(t *testing.T, f operatorFields) proto.BaseResponse {
	t.Helper()
	public, proof := operatorSign(t, opRecovery, f.derivation, f.token())
	request := proto.OperatorCommandRequest{Op: proto.OperatorCommandComplete, ChallengeID: f.challenge, Proof: proof, VerifierPublicKey: public}
	if f.step == "record" {
		request.VerifierSignature = accountSign(t, s.pair.PrivateKey, "dragpass.operatorrecoveryverifier|1|"+f.challenge+"|"+public)
	}
	return s.command(request)
}

// accountSign does what the command does with the account key it opened.
func accountSign(t *testing.T, privateKeyPEM, statement string) string {
	t.Helper()
	private, err := crypto.ParsePrivateKey(privateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := crypto.SignData(private, statement)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(signature)
}

func (s *operatorStage) result(challenge string) proto.BaseResponse {
	return HandleOperatorRecoveryProofResult(s.deps, proto.OperatorRecoveryProofResultRequest{ChallengeID: challenge})
}

func (s *operatorStage) wantState(t *testing.T, challenge, state string) proto.OperatorRecoveryProofResultResponseData {
	t.Helper()
	response := s.result(challenge)
	if !response.Success {
		t.Fatalf("result: %+v", response)
	}
	data := response.Data.(proto.OperatorRecoveryProofResultResponseData)
	if data.State != state {
		t.Fatalf("state = %q, want %q", data.State, state)
	}
	if state != proto.OperatorRecoveryStateDone && (data.Proof != "" || data.VerifierPublicKey != "" || data.VerifierSignature != "") {
		t.Fatalf("a %s answer carries a proof", state)
	}
	return data
}

func wantOperatorCode(t *testing.T, name string, response proto.BaseResponse, code errs.ErrorCode) {
	t.Helper()
	if response.Success || response.ErrorCode != string(code) || response.Data != nil {
		t.Fatalf("%s: %+v, want %s", name, response, code)
	}
}

func TestOperatorRecoveryProofRoundTripOfEveryStep(t *testing.T) {
	for _, step := range opSteps {
		t.Run(step, func(t *testing.T) {
			s := newOperatorStage(t)
			before := s.store.Snapshot()
			f := s.fields(t, step)
			s.open(t, f)
			s.wantState(t, f.challenge, proto.OperatorRecoveryStateWaiting)

			read := s.command(proto.OperatorCommandRequest{Op: proto.OperatorCommandRead})
			if !read.Success {
				t.Fatalf("read: %+v", read)
			}
			data := read.Data.(proto.OperatorCommandReadData)
			if data.ChallengeToken != f.token() {
				t.Fatal("the command read another request")
			}
			if record := step == "record"; (data.WrappedKeeperB64 == s.wrapped) != record || (data.Alias == opAlias) != record {
				t.Fatalf("read carries the wrong key check input for %s", step)
			}

			if response := s.complete(t, f); !response.Success {
				t.Fatalf("complete: %+v", response)
			}
			done := s.wantState(t, f.challenge, proto.OperatorRecoveryStateDone)
			public, proof := operatorSign(t, opRecovery, f.derivation, f.token())
			if done.Proof != proof || done.VerifierPublicKey != public {
				t.Fatal("result is not the proof of this request")
			}
			if step == "record" {
				accountKey, _ := crypto.ParsePublicKey(s.pair.PublicKey)
				signature, _ := base64.StdEncoding.DecodeString(done.VerifierSignature)
				if err := crypto.VerifySignature(accountKey, "dragpass.operatorrecoveryverifier|1|"+f.challenge+"|"+public, signature); err != nil {
					t.Fatalf("verifier signature: %v", err)
				}
			} else if done.VerifierSignature != "" {
				t.Fatal("only the record step signs the public key")
			}

			wantOperatorCode(t, "a second result", s.result(f.challenge), errs.ErrCodeNotFound)
			wantOperatorCode(t, "opening it again", HandleOperatorRecoveryProofOpen(s.deps, s.openRequest(f)), errs.ErrCodeValidation)
			wantOperatorCode(t, "reading after the end", s.command(proto.OperatorCommandRequest{Op: proto.OperatorCommandRead}), errs.ErrCodeNotFound)
			if !maps.Equal(before, s.store.Snapshot()) {
				t.Fatal("the keyring changed")
			}
			for _, secret := range []string{opRecovery, strings.ReplaceAll(opRecovery, "-", ""), s.wrapped, proof} {
				if s.log.Contains(secret) {
					t.Fatal("a log line carries key material, a wrapped key or the proof")
				}
			}
		})
	}
}

func TestOperatorRecoveryProofOpenRefusals(t *testing.T) {
	s := newOperatorStage(t)
	later := func(f operatorFields, by int64) operatorFields { f.issued += by; f.expires += by; return f }
	start, record, claim := s.fields(t, "start"), s.fields(t, "record"), s.fields(t, "generation_claim")
	edit := func(f operatorFields, change func(*operatorFields)) operatorFields { change(&f); return f }
	hash := strings.Repeat("ab", 32)
	cases := []struct {
		name    string
		request proto.OperatorRecoveryProofOpenRequest
	}{
		{"another prefix", proto.OperatorRecoveryProofOpenRequest{ChallengeToken: "dragpass.operatorhandoff|1|x", Signature: "sig"}},
		{"no signature", proto.OperatorRecoveryProofOpenRequest{ChallengeToken: start.token()}},
		{"another account", s.openRequest(edit(start, func(f *operatorFields) { f.account, f.derivation = opReplaced, opReplaced }))},
		{"another account key", s.openRequest(edit(start, func(f *operatorFields) { f.accountKey = hash }))},
		{"another derivation account", s.openRequest(edit(start, func(f *operatorFields) { f.derivation = opReplaced }))},
		{"generation step without a generation", s.openRequest(edit(claim, func(f *operatorFields) { f.generation = "-" }))},
		{"generation step without a replaced operator", s.openRequest(edit(claim, func(f *operatorFields) { f.replaced = "-" }))},
		{"expired", s.openRequest(later(start, -590))},
		{"issued in the future", s.openRequest(later(start, 16))},
		{"record without a wrapped key", proto.OperatorRecoveryProofOpenRequest{ChallengeToken: record.token(), Signature: "sig"}},
		{"record with another wrapped key", proto.OperatorRecoveryProofOpenRequest{ChallengeToken: record.token(), Signature: "sig", WrappedKeeperB64: "AAAA" + s.wrapped}},
		{"record without the hash", s.openRequest(edit(record, func(f *operatorFields) { f.wrapped = "-" }))},
		{"start with a wrapped key", proto.OperatorRecoveryProofOpenRequest{ChallengeToken: start.token(), Signature: "sig", WrappedKeeperB64: s.wrapped}},
		{"claim with a wrapped key", proto.OperatorRecoveryProofOpenRequest{ChallengeToken: claim.token(), Signature: "sig", WrappedKeeperB64: s.wrapped}},
	}
	for _, c := range cases {
		wantOperatorCode(t, c.name, HandleOperatorRecoveryProofOpen(s.deps, c.request), errs.ErrCodeValidation)
		wantOperatorCode(t, c.name+": nothing is open", s.command(proto.OperatorCommandRequest{Op: proto.OperatorCommandRead}), errs.ErrCodeNotFound)
	}
	future := HandleOperatorRecoveryProofOpen(s.deps, s.openRequest(later(start, 16)))
	if !strings.Contains(future.Error, "check this computer's clock") {
		t.Fatalf("a request from the future: %q", future.Error)
	}
	// 10 s have passed since the issue time, so 15 s more is 5 s ahead.
	if response := HandleOperatorRecoveryProofOpen(s.deps, s.openRequest(later(start, 15))); !response.Success {
		t.Fatalf("5 s ahead: %+v", response)
	}

	bad := newOperatorStage(t)
	bad.deps.ServerKeyVerifier = testdouble.AlwaysFailVerifier{Err: errors.New("server signature verification failed: stub")}
	wantOperatorCode(t, "server signature", HandleOperatorRecoveryProofOpen(bad.deps, bad.openRequest(bad.fields(t, "start"))), errs.ErrCodeCryptoFailure)
	wantOperatorCode(t, "nothing is open", bad.command(proto.OperatorCommandRequest{Op: proto.OperatorCommandRead}), errs.ErrCodeNotFound)
}

func TestOperatorRecoveryProofNeedsTheSignedInAccountAtEveryPoint(t *testing.T) {
	signOut := func(t *testing.T, s *operatorStage) {
		if _, _, err := keychain.SignOutAccountBinding(s.store); err != nil {
			t.Fatal(err)
		}
	}
	switchAccount := func(t *testing.T, s *operatorStage) {
		if _, _, err := keychain.SetAccountBinding(s.store, opReplaced, "bob", true); err != nil {
			t.Fatal(err)
		}
	}
	replaceKey := func(t *testing.T, s *operatorStage) {
		pair, err := crypto.GenerateRSAKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(keychain.SavePrivateKey(s.store, pair.PrivateKey), keychain.SavePublicKey(s.store, pair.PublicKey)); err != nil {
			t.Fatal(err)
		}
	}
	for name, change := range map[string]func(*testing.T, *operatorStage){"signed out": signOut, "another account": switchAccount, "another account key": replaceKey} {
		t.Run(name, func(t *testing.T) {
			s := newOperatorStage(t)
			f := s.fields(t, "record")
			request := s.openRequest(f)
			change(t, s)
			wantOperatorCode(t, "open", HandleOperatorRecoveryProofOpen(s.deps, request), errs.ErrCodeValidation)

			s = newOperatorStage(t)
			f = s.fields(t, "record")
			s.open(t, f)
			change(t, s)
			wantOperatorCode(t, "read", s.command(proto.OperatorCommandRequest{Op: proto.OperatorCommandRead}), errs.ErrCodeValidation)
			wantOperatorCode(t, "complete", s.complete(t, f), errs.ErrCodeValidation)

			s = newOperatorStage(t)
			f = s.fields(t, "record")
			s.open(t, f)
			if response := s.complete(t, f); !response.Success {
				t.Fatalf("complete: %+v", response)
			}
			change(t, s)
			wantOperatorCode(t, "result", s.result(f.challenge), errs.ErrCodeValidation)
		})
	}

	// The running Keeper does not read the account's private key for this: a
	// completion passes with an empty slot.
	s := newOperatorStage(t)
	f := s.fields(t, "record")
	s.open(t, f)
	if err := keychain.DeletePrivateKey(s.store); err != nil {
		t.Fatal(err)
	}
	if response := s.complete(t, f); !response.Success {
		t.Fatalf("complete: %+v", response)
	}
}

func TestOperatorRecoveryProofStoreReadFailureIsAnError(t *testing.T) {
	s := newOperatorStage(t)
	f := s.fields(t, "start")
	s.open(t, f)
	s.deps.Store = failingGetStore{s.store}
	wantOperatorCode(t, "open", HandleOperatorRecoveryProofOpen(s.deps, s.openRequest(f)), errs.ErrCodeStorageFailure)
	wantOperatorCode(t, "read", s.command(proto.OperatorCommandRequest{Op: proto.OperatorCommandRead}), errs.ErrCodeStorageFailure)
	wantOperatorCode(t, "complete", s.complete(t, f), errs.ErrCodeStorageFailure)
	wantOperatorCode(t, "result", s.result(f.challenge), errs.ErrCodeStorageFailure)
}

type failingGetStore struct{ *testdouble.MemorySecretStore }

func (failingGetStore) Get(string, string) (string, error) {
	return "", errors.New("keyring unavailable")
}

func TestOperatorCommandCompleteRefusesAnyProofButTheOneOfTheOpenRequest(t *testing.T) {
	s := newOperatorStage(t)
	f := s.fields(t, "start")
	wantOperatorCode(t, "nothing open", s.complete(t, f), errs.ErrCodeNotFound)
	s.open(t, f)
	public, proof := operatorSign(t, opRecovery, f.derivation, f.token())
	otherPublic, otherProof := operatorSign(t, "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ", f.derivation, f.token())
	_, overAnother := operatorSign(t, opRecovery, f.derivation, f.token()+"0")
	complete := func(challenge, proof, public string) proto.BaseResponse {
		return s.command(proto.OperatorCommandRequest{Op: proto.OperatorCommandComplete, ChallengeID: challenge, Proof: proof, VerifierPublicKey: public})
	}
	wantOperatorCode(t, "another challenge", complete(opChallenge2, proof, public), errs.ErrCodeNotFound)
	wantOperatorCode(t, "a key the request does not name", complete(f.challenge, otherProof, otherPublic), errs.ErrCodeCryptoFailure)
	wantOperatorCode(t, "a signature over other bytes", complete(f.challenge, overAnother, public), errs.ErrCodeCryptoFailure)
	wantOperatorCode(t, "a short public key", complete(f.challenge, proof, "AAAA"), errs.ErrCodeValidation)
	wantOperatorCode(t, "a public key with a line break", complete(f.challenge, proof, public+"\n"), errs.ErrCodeValidation)
	wantOperatorCode(t, "no proof", complete(f.challenge, "", public), errs.ErrCodeValidation)
	wantOperatorCode(t, "an unknown operation", s.command(proto.OperatorCommandRequest{Op: "sign"}), errs.ErrCodeValidation)
	s.wantState(t, f.challenge, proto.OperatorRecoveryStateWaiting)
	if response := complete(f.challenge, proof, public); !response.Success {
		t.Fatalf("complete: %+v", response)
	}
	wantOperatorCode(t, "a second completion", complete(f.challenge, proof, public), errs.ErrCodeNotFound)
	s.wantState(t, f.challenge, proto.OperatorRecoveryStateDone)
}

// A process that holds the local secret can send a completion. In the record
// step that must not get it the account key's signature over a key it chose.
func TestOperatorCommandRecordRefusesAKeyTheAccountKeyDidNotSign(t *testing.T) {
	s := newOperatorStage(t)
	f := s.fields(t, "record")
	s.open(t, f)
	public, proof := operatorSign(t, "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ", f.derivation, f.token())
	other, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	const statement = "dragpass.operatorrecoveryverifier|1|"
	rightPublic, _ := operatorSign(t, opRecovery, f.derivation, f.token())
	for name, signature := range map[string]string{
		"no signature":                             "",
		"not Base64":                               "!",
		"by another RSA key":                       accountSign(t, other.PrivateKey, statement+f.challenge+"|"+public),
		"by the account key for another key":       accountSign(t, s.pair.PrivateKey, statement+f.challenge+"|"+rightPublic),
		"by the account key for another challenge": accountSign(t, s.pair.PrivateKey, statement+opChallenge2+"|"+public),
	} {
		wantOperatorCode(t, name, s.command(proto.OperatorCommandRequest{
			Op: proto.OperatorCommandComplete, ChallengeID: f.challenge, Proof: proof, VerifierPublicKey: public, VerifierSignature: signature,
		}), errs.ErrCodeCryptoFailure)
		s.wantState(t, f.challenge, proto.OperatorRecoveryStateWaiting)
	}

	// The other steps have no such statement.
	s = newOperatorStage(t)
	f = s.fields(t, "start")
	s.open(t, f)
	public, proof = operatorSign(t, opRecovery, f.derivation, f.token())
	wantOperatorCode(t, "a signature in another step", s.command(proto.OperatorCommandRequest{
		Op: proto.OperatorCommandComplete, ChallengeID: f.challenge, Proof: proof, VerifierPublicKey: public,
		VerifierSignature: accountSign(t, s.pair.PrivateKey, statement+f.challenge+"|"+public),
	}), errs.ErrCodeValidation)
	s.wantState(t, f.challenge, proto.OperatorRecoveryStateWaiting)
}

func TestOperatorRecoveryProofCancelledAndExpired(t *testing.T) {
	s := newOperatorStage(t)
	f := s.fields(t, "start")
	s.open(t, f)
	wantOperatorCode(t, "cancel of another", s.command(proto.OperatorCommandRequest{Op: proto.OperatorCommandCancel, ChallengeID: opChallenge2}), errs.ErrCodeNotFound)
	if response := s.command(proto.OperatorCommandRequest{Op: proto.OperatorCommandCancel, ChallengeID: f.challenge}); !response.Success {
		t.Fatalf("cancel: %+v", response)
	}
	s.wantState(t, f.challenge, proto.OperatorRecoveryStateCancelled)
	wantOperatorCode(t, "complete after cancel", s.complete(t, f), errs.ErrCodeNotFound)
	wantOperatorCode(t, "open after cancel", HandleOperatorRecoveryProofOpen(s.deps, s.openRequest(f)), errs.ErrCodeValidation)

	s = newOperatorStage(t)
	s.open(t, f2(s, t))
	g := f2(s, t)
	*s.now = time.Unix(g.expires, 0)
	wantOperatorCode(t, "read when expired", s.command(proto.OperatorCommandRequest{Op: proto.OperatorCommandRead}), errs.ErrCodeNotFound)
	wantOperatorCode(t, "complete when expired", s.complete(t, g), errs.ErrCodeNotFound)
	s.wantState(t, g.challenge, proto.OperatorRecoveryStateExpired)

	// A proof nobody fetched in time is not handed out later.
	s = newOperatorStage(t)
	g = f2(s, t)
	s.open(t, g)
	if response := s.complete(t, g); !response.Success {
		t.Fatalf("complete: %+v", response)
	}
	*s.now = time.Unix(g.expires, 0)
	s.wantState(t, g.challenge, proto.OperatorRecoveryStateExpired)
}

func f2(s *operatorStage, t *testing.T) operatorFields { return s.fields(t, "complete") }

// One request at a time: a newer one takes the place of the older, whose
// command then finds nothing. Opening the same one again keeps it.
func TestOperatorRecoveryProofKeepsOneRequest(t *testing.T) {
	s := newOperatorStage(t)
	first := s.fields(t, "start")
	s.open(t, first)
	s.open(t, first)
	second := first
	second.challenge = opChallenge2
	s.open(t, second)
	wantOperatorCode(t, "the replaced request", s.complete(t, first), errs.ErrCodeNotFound)
	wantOperatorCode(t, "result of the replaced request", s.result(first.challenge), errs.ErrCodeNotFound)
	s.wantState(t, second.challenge, proto.OperatorRecoveryStateWaiting)

	changed := second
	changed.step = "complete"
	wantOperatorCode(t, "the same challenge with other bytes", HandleOperatorRecoveryProofOpen(s.deps, s.openRequest(changed)), errs.ErrCodeValidation)
}

// The answers and the messages of the two actions have no field for the RK24,
// and a refusal names a field, never its value.
func TestOperatorRecoveryProofAnswersCarryNoSecret(t *testing.T) {
	s := newOperatorStage(t)
	f := s.fields(t, "record")
	s.open(t, f)
	answers := []proto.BaseResponse{s.complete(t, f), s.result(f.challenge), s.result("x")}
	for _, answer := range answers {
		raw, err := json.Marshal(answer)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{opRecovery, strings.ReplaceAll(opRecovery, "-", ""), s.wrapped, "PRIVATE KEY"} {
			if bytes.Contains(raw, []byte(secret)) {
				t.Fatal("an answer carries a secret")
			}
		}
	}
}
