package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/awnumar/memguard"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/localrpc"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/recoverykey"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

const (
	commandTestKey   = "TEST-KEYT-ESTK-EYTE-STKE-Y234"
	commandWrongKey  = "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ"
	commandTestAlias = "operator-alice"
)

// commandVector is the golden request of one step.
func commandVector(t *testing.T, step string) (request, proof, publicKey string) {
	t.Helper()
	raw, err := os.ReadFile("internal/keystore/testdata/operator-recovery-proof-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Derivation struct {
			Vectors []struct {
				PublicKeyB64 string `json:"public_key_b64"`
			} `json:"vectors"`
		} `json:"derivation"`
		Requests []struct {
			Fields   map[string]string `json:"fields"`
			Request  string            `json:"request"`
			ProofB64 string            `json:"proof_b64"`
		} `json:"requests"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for _, r := range v.Requests {
		if r.Fields["step"] == step {
			return r.Request, r.ProofB64, v.Derivation.Vectors[0].PublicKeyB64
		}
	}
	t.Fatalf("no vector for %s", step)
	return "", "", ""
}

type fakeKeeper struct {
	data      proto.OperatorCommandReadData
	readErr   error
	doneErr   error
	completed []string
	cancelled []string
}

func (k *fakeKeeper) Read() (proto.OperatorCommandReadData, error) { return k.data, k.readErr }
func (k *fakeKeeper) Complete(challenge, proof, public, verifierSignature string) error {
	k.completed = append(k.completed, challenge, proof, public, verifierSignature)
	return k.doneErr
}
func (k *fakeKeeper) Cancel(challenge string) error {
	k.cancelled = append(k.cancelled, challenge)
	return nil
}

// fakeTerminal answers each prompt with the next line; with none left it
// waits for ever, like a person who does not type.
type fakeTerminal struct {
	lines    []string
	late     chan terminalLine // what the last prompt without a line left answers
	prompts  []string
	hidden   []bool
	given    []*memguard.LockedBuffer
	restored int
	onPrompt func(n int)
}

func (f *fakeTerminal) ReadLine(prompt string, hidden bool) <-chan terminalLine {
	f.prompts, f.hidden = append(f.prompts, prompt), append(f.hidden, hidden)
	result := make(chan terminalLine, 1)
	if f.onPrompt != nil {
		f.onPrompt(len(f.prompts))
	}
	if len(f.lines) == 0 {
		if f.late != nil {
			return f.late
		}
		return result
	}
	line := f.lines[0]
	f.lines = f.lines[1:]
	if line == "<eof>" {
		result <- terminalLine{err: io.EOF}
		return result
	}
	buffer := memguard.NewBuffer(terminalLineMax)
	n := copy(buffer.Bytes(), line)
	f.given = append(f.given, buffer)
	result <- terminalLine{buffer: buffer, length: n}
	return result
}

func (f *fakeTerminal) Restore() { f.restored++ }

type commandRun struct {
	command  *operatorCommand
	keeper   *fakeKeeper
	terminal *fakeTerminal
	out      *bytes.Buffer
	signals  chan os.Signal
	now      time.Time
}

func newCommandRun(t *testing.T, step string, lines ...string) *commandRun {
	t.Helper()
	request, _, _ := commandVector(t, step)
	r := &commandRun{
		keeper:   &fakeKeeper{data: proto.OperatorCommandReadData{ChallengeToken: request}},
		terminal: &fakeTerminal{lines: lines},
		out:      &bytes.Buffer{},
		signals:  make(chan os.Signal, 1),
		now:      time.Unix(1_800_000_010, 0),
	}
	r.command = &operatorCommand{
		keeper: r.keeper, terminal: r.terminal, out: r.out, interrupted: r.signals, now: func() time.Time { return r.now },
		expiredWait: 50 * time.Millisecond,
	}
	return r
}

func (r *commandRun) checkClean(t *testing.T, err error) {
	t.Helper()
	text := r.out.String()
	if err != nil {
		text += err.Error()
	}
	for _, secret := range []string{commandTestKey, strings.ReplaceAll(commandTestKey, "-", ""), commandWrongKey} {
		if strings.Contains(text, secret) {
			t.Error("the output carries a typed key")
		}
	}
	for _, buffer := range r.terminal.given {
		if buffer.IsAlive() {
			t.Error("a typed line was not wiped")
		}
	}
	if r.terminal.restored == 0 {
		t.Error("the terminal was not restored")
	}
	for i, prompt := range r.terminal.prompts {
		if r.terminal.hidden[i] != (i > 0) {
			t.Errorf("prompt %q: hidden = %v", prompt, r.terminal.hidden[i])
		}
	}
}

func TestOperatorCommandProvesTheKeyOfEachStep(t *testing.T) {
	for _, step := range []string{"start", "complete", "generation_claim", "generation_complete"} {
		t.Run(step, func(t *testing.T) {
			request, proof, public := commandVector(t, step)
			r := newCommandRun(t, step, "yes", " test keyt estk-eyte-stke-y234 ")
			if err := r.command.run(); err != nil {
				t.Fatal(err)
			}
			parsed, err := proto.ParseOperatorRecoveryRequest(request)
			if err != nil {
				t.Fatal(err)
			}
			if len(r.keeper.completed) != 4 || r.keeper.completed[0] != parsed.ChallengeID || r.keeper.completed[1] != proof || r.keeper.completed[2] != public || r.keeper.completed[3] != "" {
				t.Fatal("the command did not hand back the golden proof")
			}
			if len(r.keeper.cancelled) != 0 {
				t.Fatal("an answered request was cancelled")
			}
			r.checkClean(t, nil)
		})
	}
}

// The whole text, per step: it is what the person decides on.
func TestOperatorCommandShowsWhatIsProved(t *testing.T) {
	local := time.Local
	time.Local = time.UTC
	t.Cleanup(func() { time.Local = local })
	for step, want := range map[string]string{
		"record": `DragPass Keeper: confirm with your recovery key

  Purpose                  Record this account's recovery key for operator ceremonies
  Operator console         https://operator.example
  Deployment               55555555-5555-4555-8555-555555555555
  Ceremony                 66666666-6666-4666-8666-666666666666
  Operator                 33333333-3333-4333-8333-333333333333
  Account                  11111111-1111-4111-8111-111111111111
  Expires                  08:10

Type this account's current recovery key.

This is not an account recovery. Your account key, devices, sign-ins and
recovery key do not change. The recovery key is not sent to the App, the
console or the server.

If you did not start this in the operator console, press Ctrl+C.

`,
		"start": `DragPass Keeper: confirm with your recovery key

  Purpose                  Replace a lost operator security key (start)
  Operator console         https://operator.example
  Deployment               55555555-5555-4555-8555-555555555555
  Ceremony                 66666666-6666-4666-8666-666666666666
  Operator                 33333333-3333-4333-8333-333333333333
  Account                  11111111-1111-4111-8111-111111111111
  Expires                  08:10

Type the recovery key that was recorded for this operator. If a newer
recovery key was issued and not recorded, the newer one does not work here.

This is not an account recovery. Your account key, devices, sign-ins and
recovery key do not change. The recovery key is not sent to the App, the
console or the server.

If you did not start this in the operator console, press Ctrl+C.

`,
		"generation_claim": `DragPass Keeper: confirm with your recovery key

  Purpose                  Replace an operator in a recovery generation (claim)
  Generation               1
  Operator console         https://operator.example
  Deployment               55555555-5555-4555-8555-555555555555
  Ceremony                 66666666-6666-4666-8666-666666666666
  New operator             33333333-3333-4333-8333-333333333333
  Signed-in account        22222222-2222-4222-8222-222222222222
  Replaced operator        44444444-4444-4444-8444-444444444444
  Recovery key of account  11111111-1111-4111-8111-111111111111
  Expires                  08:10

Type the recovery key that was recorded for the replaced operator, not one
that was issued later and not the one of the signed-in account.

This is not an account recovery. Your account key, devices, sign-ins and
recovery key do not change. The recovery key is not sent to the App, the
console or the server.

If you did not start this in the operator console, press Ctrl+C.

`,
	} {
		r := newCommandRun(t, step, "no", "<eof>")
		if step == "record" {
			// wrapped_keeper_b64 of the vector file: the one the request names.
			r.keeper.data.WrappedKeeperB64 = base64.StdEncoding.EncodeToString([]byte("example recovery_wrapped_keeper, not a real ciphertext"))
		}
		_ = r.command.run()
		if got := r.out.String(); !strings.HasPrefix(got, want) {
			t.Errorf("%s text:\n%s", step, got)
		}
	}
	for step, purpose := range map[string]string{
		"complete":            "  Purpose                  Replace a lost operator security key (completion)\n",
		"generation_complete": "  Purpose                  Replace an operator in a recovery generation (completion)\n",
	} {
		r := newCommandRun(t, step, "no", "<eof>")
		_ = r.command.run()
		if !strings.Contains(r.out.String(), purpose) ||
			!strings.Contains(r.out.String(), "  Deployment               55555555-5555-4555-8555-555555555555\n  Ceremony                 66666666-6666-4666-8666-666666666666\n") {
			t.Errorf("%s text:\n%s", step, r.out.String())
		}
	}
}

func TestOperatorCommandReadsNoKeyBeforeTheConfirmation(t *testing.T) {
	for _, answer := range []string{"", "no", "y", "yes please", "<eof>", commandTestKey} {
		r := newCommandRun(t, "start", answer, commandTestKey)
		err := r.command.run()
		if !errors.Is(err, errOperatorCancelled) || len(r.terminal.prompts) != 1 || len(r.keeper.completed) != 0 || len(r.keeper.cancelled) != 1 {
			t.Errorf("answer %d characters: err=%v prompts=%d cancelled=%d", len(answer), err, len(r.terminal.prompts), len(r.keeper.cancelled))
		}
		r.checkClean(t, err)
	}
	r := newCommandRun(t, "start", " YES ", commandTestKey)
	if err := r.command.run(); err != nil {
		t.Errorf("YES: %v", err)
	}
}

func TestOperatorCommandKeepsAWrongKeyLocalAndEndsAfterFive(t *testing.T) {
	wrong := []string{commandWrongKey, "", "TEST-KEYT", strings.Repeat("A", terminalLineMax), "TEST-KEYT-ESTK-EYTE-STKE-Y235", commandTestKey}
	r := newCommandRun(t, "start", append([]string{"yes"}, wrong...)...)
	err := r.command.run()
	if !errors.Is(err, errOperatorTooManyTries) || len(r.terminal.prompts) != 6 {
		t.Fatalf("err = %v after %d prompts", err, len(r.terminal.prompts))
	}
	if len(r.keeper.completed) != 0 || len(r.keeper.cancelled) != 1 {
		t.Fatal("a wrong key left the command, or the request stayed open")
	}
	r.checkClean(t, err)
	if got := strings.Count(r.out.String(), "That does not match the recovery key recorded for this operator."); got != 5 {
		t.Fatalf("%d refusals in:\n%s", got, r.out.String())
	}

	r = newCommandRun(t, "start", "yes", commandWrongKey, commandWrongKey, commandWrongKey, commandWrongKey, commandTestKey)
	if err := r.command.run(); err != nil || len(r.keeper.completed) != 4 {
		t.Fatalf("the right key at the fifth try: %v", err)
	}
	r.checkClean(t, nil)
}

// accountBundle is the plaintext of the wrapped key of the account whose
// signing pair is given.
func accountBundle(t *testing.T, signing *crypto.KeyPair) []byte {
	t.Helper()
	bundle, err := recoverykey.BuildBundle([]byte(signing.PrivateKey), []byte(testdouble.EncryptionPairOf(signing.PublicKey).PrivateKey), testdouble.DEKCommitment)
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

// recordRun also returns the public half of the account key in the wrapped key.
func recordRun(t *testing.T, wrappedWith, alias string, lines ...string) (*commandRun, string) {
	t.Helper()
	pair, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, wrapKey, err := recoverykey.Derive([]byte(wrappedWith), commandTestAlias, recoverykey.Version)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := crypto.AESGCMEncryptBase64(rand.Reader, wrapKey, accountBundle(t, pair))
	if err != nil {
		t.Fatal(err)
	}
	r := newCommandRun(t, "record", lines...)
	fields := strings.Split(r.keeper.data.ChallengeToken, "|")
	fields[12] = crypto.AccountKeyFingerprint([]byte(pair.PublicKey))
	fields[14] = proto.OperatorRecoveryWrappedKeyHash(wrapped)
	r.keeper.data = proto.OperatorCommandReadData{ChallengeToken: strings.Join(fields, "|"), Alias: alias, WrappedKeeperB64: wrapped}
	return r, pair.PublicKey
}

func TestOperatorCommandRecordsOnlyTheAccountsOwnRecoveryKey(t *testing.T) {
	r, accountKeyPEM := recordRun(t, commandTestKey, commandTestAlias, "yes", commandWrongKey, commandTestKey)
	if err := r.command.run(); err != nil {
		t.Fatal(err)
	}
	public, err := proto.DecodeOperatorRecoveryPublicKey(r.keeper.completed[2])
	if err != nil {
		t.Fatal(err)
	}
	proof, _ := base64.StdEncoding.DecodeString(r.keeper.completed[1])
	if !ed25519.Verify(public, []byte(r.keeper.data.ChallengeToken), proof) {
		t.Fatal("the proof is not over the request")
	}
	// The account key inside the wrapped key signs the new public key, here.
	accountKey, err := crypto.ParsePublicKey(accountKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	signature, _ := base64.StdEncoding.DecodeString(r.keeper.completed[3])
	if err := crypto.VerifySignature(accountKey, "dragpass.operatorrecoveryverifier|1|"+r.keeper.completed[0]+"|"+r.keeper.completed[2], signature); err != nil {
		t.Fatalf("verifier signature: %v", err)
	}
	if strings.Count(r.out.String(), "That does not match this account's recovery key.") != 1 {
		t.Fatalf("output:\n%s", r.out.String())
	}
	r.checkClean(t, nil)

	// The typed key opens the wrapped key, but another account key is inside.
	r, _ = recordRun(t, commandTestKey, commandTestAlias, "yes", commandTestKey, "<eof>")
	fields := strings.Split(r.keeper.data.ChallengeToken, "|")
	fields[12] = strings.Repeat("ab", 32)
	r.keeper.data.ChallengeToken = strings.Join(fields, "|")
	err = r.command.run()
	if !errors.Is(err, errOperatorCancelled) || len(r.keeper.completed) != 0 || !strings.Contains(r.out.String(), "That does not match this account's recovery key.") {
		t.Fatalf("another account key: %v\n%s", err, r.out.String())
	}

	// A wrapped key that is not the one the request names is not tried at all.
	r, _ = recordRun(t, commandTestKey, commandTestAlias, "yes", commandTestKey, "<eof>")
	r.keeper.data.WrappedKeeperB64 = "AAAA" + r.keeper.data.WrappedKeeperB64
	if err := r.command.run(); err == nil || len(r.terminal.prompts) != 0 {
		t.Fatalf("another wrapped key: %v", err)
	}
}

// Each step of the signature with the account key wipes what it was given,
// also when it fails.
func TestOperatorCommandWipesTheOpenedAccountKey(t *testing.T) {
	pair, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	wiped := func(name string, secret []byte) {
		t.Helper()
		if !bytes.Equal(secret, make([]byte, len(secret))) {
			t.Errorf("%s was not wiped", name)
		}
	}
	newWrapKey := func() []byte { return bytes.Repeat([]byte{7}, 32) }
	wrapped, err := crypto.AESGCMEncryptBase64(rand.Reader, newWrapKey(), accountBundle(t, pair))
	if err != nil {
		t.Fatal(err)
	}
	wrapKey := newWrapKey()
	opened, err := openAccountKey(wrapKey, wrapped)
	if err != nil || string(opened) != pair.PrivateKey {
		t.Fatalf("open: %v", err)
	}
	wiped("the wrap key", wrapKey)
	wrapKey = newWrapKey()
	if _, err := openAccountKey(wrapKey, "AAAA"); err == nil {
		t.Fatal("opened something that is not a wrapped key")
	}
	wiped("the wrap key after a failure", wrapKey)
	barePEM, err := crypto.AESGCMEncryptBase64(rand.Reader, newWrapKey(), []byte(pair.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := openAccountKey(newWrapKey(), barePEM); err == nil || got != nil {
		t.Fatal("opened a bare PEM, the form before the recovery bundle")
	}
	for name, bundle := range map[string][]byte{"the bundle": accountBundle(t, pair), "the bundle after a failure": []byte(pair.PrivateKey)} {
		if _, err := signingKeyOfBundle(bundle); (err != nil) != (name != "the bundle") {
			t.Fatalf("%s: %v", name, err)
		}
		wiped(name, bundle)
	}

	if _, err := parseAccountKey(opened); err != nil {
		t.Fatal(err)
	}
	wiped("the opened PEM", opened)
	other := []byte("not a PEM")
	if _, err := parseAccountKey(other); err == nil {
		t.Fatal("parsed something that is not a key")
	}
	wiped("the opened bytes after a failure", other)

	for name, fingerprint := range map[string]string{
		"the account key":                 crypto.AccountKeyFingerprint([]byte(pair.PublicKey)),
		"the account key after a failure": strings.Repeat("ab", 32),
	} {
		accountKey, err := crypto.AccountSigningKey.ParsePrivate(pair.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		_, err = signVerifier(accountKey, proto.OperatorRecoveryRequest{AccountKeyFingerprint: fingerprint}, "key")
		if failed := name != "the account key"; (err != nil) != failed {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := crypto.SignData(accountKey, "message"); err == nil {
			t.Errorf("%s was not wiped: it still signs", name)
		}
	}
}

func TestOperatorCommandInterruptedAtEveryPoint(t *testing.T) {
	for name, at := range map[string]int{"at the confirmation": 1, "at the key": 2} {
		r := newCommandRun(t, "start", "yes")
		r.terminal.lines = r.terminal.lines[:at-1]
		r.terminal.onPrompt = func(n int) {
			if n == at {
				r.signals <- os.Interrupt
			}
		}
		err := r.command.run()
		if !errors.Is(err, errOperatorCancelled) || len(r.keeper.cancelled) != 1 || len(r.keeper.completed) != 0 {
			t.Errorf("%s: %v, cancelled %d", name, err, len(r.keeper.cancelled))
		}
		r.checkClean(t, err)
	}
	// Ctrl+C pressed while the typed key is being checked still means no.
	r := newCommandRun(t, "start", "yes", commandTestKey)
	r.terminal.onPrompt = func(n int) {
		if n == 2 {
			r.command.now = func() time.Time {
				r.signals <- os.Interrupt
				r.command.now = func() time.Time { return r.now }
				return r.now
			}
		}
	}
	if err := r.command.run(); !errors.Is(err, errOperatorCancelled) || len(r.keeper.completed) != 0 {
		t.Errorf("during the check: %v", err)
	}
}

func TestOperatorCommandExpiresWhileTyping(t *testing.T) {
	r := newCommandRun(t, "start", "yes")
	r.now = time.Unix(1_800_000_599, 900_000_000)
	err := r.command.run()
	if !errors.Is(err, errOperatorExpired) || len(r.keeper.completed) != 0 {
		t.Fatalf("expired at the key prompt: %v", err)
	}
	r.checkClean(t, err)

	// The key arrives, but the time has passed by then.
	r = newCommandRun(t, "start", "yes", commandTestKey)
	r.terminal.onPrompt = func(n int) {
		if n == 2 {
			r.now = time.Unix(1_800_000_600, 0)
		}
	}
	if err := r.command.run(); !errors.Is(err, errOperatorExpired) || len(r.keeper.completed) != 0 {
		t.Fatalf("expired before the signature: %v", err)
	}

	r = newCommandRun(t, "start", "yes", commandTestKey)
	r.now = time.Unix(1_800_000_600, 0)
	if err := r.command.run(); !errors.Is(err, errOperatorExpired) || len(r.terminal.prompts) != 0 {
		t.Fatalf("already expired: %v", err)
	}
}

// A person who is still typing when the request expires types into the
// command, which keeps the terminal until Enter, Ctrl+C or its limit.
func TestOperatorCommandTakesTheRestOfTheKeyAfterTheExpiry(t *testing.T) {
	start := func(t *testing.T) (*commandRun, chan error) {
		r := newCommandRun(t, "start", "yes")
		r.now = time.Unix(1_800_000_599, 900_000_000)
		r.command.expiredWait = time.Hour
		r.terminal.late = make(chan terminalLine)
		ended := make(chan error, 1)
		go func() { ended <- r.command.run() }()
		return r, ended
	}
	check := func(t *testing.T, r *commandRun, ended chan error) {
		t.Helper()
		select {
		case err := <-ended:
			if !errors.Is(err, errOperatorExpired) || len(r.keeper.completed) != 0 {
				t.Fatalf("err = %v", err)
			}
			if !strings.Contains(r.out.String(), "The request has expired. Do not type the rest of the key. Press Enter.") {
				t.Fatalf("output:\n%s", r.out.String())
			}
			r.checkClean(t, err)
		case <-time.After(5 * time.Second):
			t.Fatal("the command did not end")
		}
	}
	stillWaits := func(t *testing.T, ended chan error) {
		t.Helper()
		select {
		case <-ended:
			t.Fatal("the command gave the terminal back while the key was being typed")
		case <-time.After(500 * time.Millisecond):
		}
	}

	r, ended := start(t)
	stillWaits(t, ended)
	rest := memguard.NewBuffer(terminalLineMax)
	r.terminal.given = append(r.terminal.given, rest)
	r.terminal.late <- terminalLine{buffer: rest, length: copy(rest.Bytes(), commandTestKey)}
	check(t, r, ended)

	r, ended = start(t)
	stillWaits(t, ended)
	r.signals <- os.Interrupt
	check(t, r, ended)
}

// The command knows that the running Keeper took the proof, not that the App
// fetched it, and a proof nobody fetches in time is dropped.
func TestOperatorCommandSaysOnlyThatKeeperHasTheProof(t *testing.T) {
	local := time.Local
	time.Local = time.UTC
	t.Cleanup(func() { time.Local = local })
	r := newCommandRun(t, "start", "yes", commandTestKey)
	if err := r.command.run(); err != nil {
		t.Fatal(err)
	}
	const want = "Confirmed. Keeper has the proof, and the DragPass app must fetch it before 08:10.\n" +
		"Go back to the app now.\n"
	if !strings.HasSuffix(r.out.String(), want) {
		t.Fatalf("output:\n%s", r.out.String())
	}
}

func TestOperatorCommandWithoutAValidRequestAsksNothing(t *testing.T) {
	r := newCommandRun(t, "start", "yes", commandTestKey)
	r.keeper.readErr = &localrpc.OperatorCommandError{Code: "not_found", Message: "x"}
	if err := r.command.run(); !errors.Is(err, errOperatorNothingOpen) || len(r.terminal.prompts) != 0 {
		t.Fatalf("nothing open: %v", err)
	}
	r = newCommandRun(t, "start", "yes", commandTestKey)
	r.keeper.data.ChallengeToken = strings.Replace(r.keeper.data.ChallengeToken, "|start|", "|other|", 1)
	if err := r.command.run(); err == nil || len(r.terminal.prompts) != 0 || r.out.Len() != 0 {
		t.Fatalf("an unknown step: %v\n%s", err, r.out.String())
	}
	r = newCommandRun(t, "start", "yes", commandTestKey)
	r.keeper.doneErr = &localrpc.OperatorCommandError{Code: "not_found", Message: "x"}
	if err := r.command.run(); err == nil || strings.Contains(r.out.String(), "Confirmed") {
		t.Fatalf("a refused completion: %v", err)
	}
}

// A key given as an argument is refused and not repeated.
func TestOperatorCommandTakesNoArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"other"}, {"recovery-key", commandTestKey}, {"recovery-key", "--key=" + commandTestKey}} {
		var out bytes.Buffer
		err := runOperatorCommand(args, &out)
		if err == nil || !strings.Contains(err.Error(), "usage: dragpass-keeper operator recovery-key") {
			t.Fatalf("%d arguments: %v", len(args), err)
		}
		if strings.Contains(err.Error()+out.String(), commandTestKey) {
			t.Fatal("the refusal repeats the argument")
		}
	}
}

// Two console sessions of one account get requests that differ, among what the
// command shows, only in this code. It stands right above the first prompt.
func TestOperatorCommandShowsTheRequestCodeBeforeItAsks(t *testing.T) {
	for _, step := range []string{"record", "start", "complete", "generation_claim", "generation_complete"} {
		r, _ := recordRun(t, commandTestKey, commandTestAlias, "no")
		if step != "record" {
			r = newCommandRun(t, step, "no")
		}
		fields := strings.Split(r.keeper.data.ChallengeToken, "|")
		fields[2] = "3f9a0c21-7777-4777-8777-777777777777"
		r.keeper.data.ChallengeToken = strings.Join(fields, "|")
		shown := ""
		r.terminal.onPrompt = func(n int) {
			if n == 1 {
				shown = r.out.String()
			}
		}
		_ = r.command.run()
		if want := "\n\nRequest code: 3f9a-0c21\n" +
			"Continue only if the operator console shows the same request code.\n\n"; !strings.HasSuffix(shown, want) {
			t.Errorf("%s: before the first prompt:\n%s", step, shown)
		}
	}
}

// The code is cut from a checked id only: a request with an id of another form
// shows nothing at all.
func TestOperatorCommandShowsNoCodeOfAnotherForm(t *testing.T) {
	for _, id := range []string{"", "3f9a", "3F9A0C21-7777-4777-8777-777777777777", "\x1b[2J0c21-7777-4777-8777-777777777777", "00000000-0000-0000-0000-000000000000"} {
		r := newCommandRun(t, "start", "yes", commandTestKey)
		fields := strings.Split(r.keeper.data.ChallengeToken, "|")
		fields[2] = id
		r.keeper.data.ChallengeToken = strings.Join(fields, "|")
		if err := r.command.run(); err == nil || len(r.terminal.prompts) != 0 || r.out.Len() != 0 {
			t.Errorf("challenge id %q: err = %v, output %q", id, err, r.out.String())
		}
	}
}

// The console shows lowercase hex(sha256(raw public key)) at the second
// security key of a recording. The command shows the same once Keeper took the
// proof, and only then.
func TestOperatorCommandShowsTheFingerprintOfTheRecordedKey(t *testing.T) {
	local := time.Local
	time.Local = time.UTC
	t.Cleanup(func() { time.Local = local })
	const label = "Recovery key fingerprint"

	r, _ := recordRun(t, commandTestKey, commandTestAlias, "yes", commandWrongKey, commandTestKey)
	beforeTheProof := ""
	r.terminal.onPrompt = func(int) { beforeTheProof = r.out.String() }
	if err := r.command.run(); err != nil {
		t.Fatal(err)
	}
	public, err := base64.StdEncoding.DecodeString(r.keeper.completed[2])
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("\nRecovery key fingerprint:\n  %x\n", sha256.Sum256(public)) +
		"The operator console shows this fingerprint when the second security key\n" +
		"confirms the recording; use that key only if the two are the same.\n\n" +
		"Confirmed. Keeper has the proof, and the DragPass app must fetch it before 08:10.\n" +
		"Go back to the app now.\n"
	if !strings.HasSuffix(r.out.String(), want) {
		t.Errorf("output:\n%s\nwant at the end:\n%s", r.out.String(), want)
	}
	if strings.Contains(beforeTheProof, label) {
		t.Error("a fingerprint was shown before there was a proof")
	}
	for _, private := range []string{r.keeper.completed[1], r.keeper.completed[3], r.keeper.data.ChallengeToken} {
		if strings.Contains(r.out.String(), private) {
			t.Error("the output carries the proof, a signature or the request")
		}
	}
	r.checkClean(t, nil)

	// A proof that Keeper refused records nothing, so there is nothing to compare.
	r, _ = recordRun(t, commandTestKey, commandTestAlias, "yes", commandTestKey)
	r.keeper.doneErr = &localrpc.OperatorCommandError{Code: "not_found", Message: "x"}
	if err := r.command.run(); err == nil || strings.Contains(r.out.String(), label) {
		t.Errorf("a refused completion: %v\n%s", err, r.out.String())
	}

	for _, step := range []string{"start", "complete", "generation_claim", "generation_complete"} {
		r := newCommandRun(t, step, "yes", commandTestKey)
		if err := r.command.run(); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(r.out.String()), "fingerprint") {
			t.Errorf("%s shows a fingerprint:\n%s", step, r.out.String())
		}
	}
}
