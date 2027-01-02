package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/dragpass/keeper/internal/keystore/localrpc"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

const (
	accountTestPassword  = "correct horse battery staple"
	accountTestChallenge = "77777777-7777-4777-8777-777777777773"
)

// fakeAccountKeeper checks the password as the running Keeper does.
type fakeAccountKeeper struct {
	data       proto.AccountCommandReissueReadData
	readErr    error
	confirmErr error
	triesLeft  int
	typed      []string
	onConfirm  func()
	cancelled  []string
}

func (k *fakeAccountKeeper) ReadReissue() (proto.AccountCommandReissueReadData, error) {
	return k.data, k.readErr
}

func (k *fakeAccountKeeper) ConfirmReissue(challenge string, password []byte) (proto.AccountCommandReissueConfirmData, error) {
	k.typed = append(k.typed, challenge+":"+string(password))
	if k.onConfirm != nil {
		k.onConfirm()
	}
	if k.confirmErr != nil {
		return proto.AccountCommandReissueConfirmData{}, k.confirmErr
	}
	confirmed := string(password) == accountTestPassword
	if !confirmed {
		k.triesLeft--
	}
	return proto.AccountCommandReissueConfirmData{Confirmed: confirmed, TriesLeft: k.triesLeft}, nil
}

func (k *fakeAccountKeeper) CancelReissue(challenge string) error {
	k.cancelled = append(k.cancelled, challenge)
	return nil
}

type accountRun struct {
	command  *accountCommand
	keeper   *fakeAccountKeeper
	terminal *fakeTerminal
	out      *bytes.Buffer
	signals  chan os.Signal
	now      time.Time
}

func reissueVectorRequests(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile("internal/keystore/testdata/recovery-key-reissue-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Requests []struct {
			Request string `json:"request"`
		} `json:"requests"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Requests) != 3 {
		t.Fatalf("%d requests: %v", len(v.Requests), err)
	}
	return []string{v.Requests[0].Request, v.Requests[1].Request, v.Requests[2].Request}
}

func newAccountRun(t *testing.T, lines ...string) *accountRun {
	t.Helper()
	r := &accountRun{
		keeper: &fakeAccountKeeper{
			data:      proto.AccountCommandReissueReadData{ChallengeToken: reissueVectorRequests(t)[2], Alias: "alice"},
			triesLeft: proto.RecoveryReissueConfirmationTries,
		},
		terminal: &fakeTerminal{lines: lines},
		out:      &bytes.Buffer{},
		signals:  make(chan os.Signal, 1),
		now:      time.Unix(1_800_000_010, 0),
	}
	r.command = &accountCommand{
		keeper: r.keeper, terminal: r.terminal, out: r.out, interrupted: r.signals, now: func() time.Time { return r.now },
		expiredWait: 50 * time.Millisecond,
	}
	return r
}

func (r *accountRun) checkClean(t *testing.T, err error) {
	t.Helper()
	text := r.out.String()
	if err != nil {
		text += err.Error()
	}
	for _, typed := range r.keeper.typed {
		if _, password, _ := strings.Cut(typed, ":"); password != "" && strings.Contains(text, password) {
			t.Error("the output carries a typed password")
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
		if strings.Contains(strings.ToLower(prompt), "recovery key") {
			t.Errorf("prompt %q asks for a recovery key", prompt)
		}
	}
}

func utcClock(t *testing.T) {
	t.Helper()
	local := time.Local
	time.Local = time.UTC
	t.Cleanup(func() { time.Local = local })
}

// The whole output of a person who mistypes once: the text is what they decide
// on.
func TestAccountCommandConfirmsWithThePassword(t *testing.T) {
	utcClock(t)
	r := newAccountRun(t, " Yes ", "a typo in the password", accountTestPassword)
	err := r.command.run()
	if err != nil {
		t.Fatal(err)
	}
	const want = `DragPass Keeper: replace your recovery key without the current one

  Account   alice (1111...)
  Expires   08:15

The DragPass app will get a new recovery key for this account, and the
current one will stop working. Whoever sees the new key can take over the
account. Continue only if you started this in the DragPass app yourself.

Nobody from DragPass will ask you to run this command.

Request code: 7777-7777
Continue only if the DragPass app shows the same request code.



That is not the DragPass password of this account. Tries left: 4.

Confirmed. Go back to the DragPass app now. It shows the new recovery key, and
you must save it there before 08:15.
`
	if r.out.String() != want {
		t.Errorf("output:\n%s", r.out.String())
	}
	if want := []string{`Type "yes" to continue: `, "DragPass password (not shown as you type): ", "DragPass password (not shown as you type): "}; strings.Join(r.terminal.prompts, "|") != strings.Join(want, "|") {
		t.Errorf("prompts = %q", r.terminal.prompts)
	}
	if len(r.keeper.typed) != 2 || r.keeper.typed[1] != accountTestChallenge+":"+accountTestPassword || len(r.keeper.cancelled) != 0 {
		t.Errorf("%d passwords checked, %d cancelled", len(r.keeper.typed), len(r.keeper.cancelled))
	}
	r.checkClean(t, nil)
}

// A request that took the place of another one says so before the code.
func TestAccountCommandSaysThatTheRequestReplacedAnother(t *testing.T) {
	utcClock(t)
	r := newAccountRun(t, "no")
	r.keeper.data.ReplacedOpenedAt = 1_799_999_700
	if err := r.command.run(); !errors.Is(err, errAccountCancelled) {
		t.Fatal(err)
	}
	const want = `Nobody from DragPass will ask you to run this command.

This request replaced another one, opened at 07:55. If you did not start
twice, somebody else did: answer no.

Request code: 7777-7777
Continue only if the DragPass app shows the same request code.
`
	if !strings.Contains(r.out.String(), want) {
		t.Errorf("output:\n%s", r.out.String())
	}
}

// What the person types is the password, spaces included; only the line break
// of a Windows console is not.
func TestAccountCommandTakesThePasswordAsTyped(t *testing.T) {
	for typed, want := range map[string]string{
		" spaces kept ": " spaces kept ", "console\r": "console", "비밀번호 열두 자 이상": "비밀번호 열두 자 이상", "": "",
	} {
		r := newAccountRun(t, "yes", typed, accountTestPassword)
		if err := r.command.run(); err != nil {
			t.Fatal(err)
		}
		if len(r.keeper.typed) == 0 || r.keeper.typed[0] != accountTestChallenge+":"+want {
			t.Errorf("a typed line of %d bytes was changed", len(typed))
		}
	}
}

func TestAccountCommandReadsNoPasswordBeforeTheConfirmation(t *testing.T) {
	for _, answer := range []string{"", "no", "y", "yes please", "<eof>", accountTestPassword} {
		r := newAccountRun(t, answer, accountTestPassword)
		err := r.command.run()
		if !errors.Is(err, errAccountCancelled) || len(r.terminal.prompts) != 1 || len(r.keeper.typed) != 0 || len(r.keeper.cancelled) != 1 {
			t.Errorf("answer of %d characters: err=%v prompts=%d cancelled=%d", len(answer), err, len(r.terminal.prompts), len(r.keeper.cancelled))
		}
		r.checkClean(t, err)
	}
}

// The running Keeper counts: another run of the command may have used tries up.
func TestAccountCommandEndsWhenKeeperHasNoTryLeft(t *testing.T) {
	r := newAccountRun(t, "yes", "wrong 1", "wrong 2", accountTestPassword)
	r.keeper.triesLeft = 2
	err := r.command.run()
	if !errors.Is(err, errAccountTooManyTries) || len(r.keeper.typed) != 2 || len(r.keeper.cancelled) != 0 {
		t.Fatalf("err = %v after %d passwords", err, len(r.keeper.typed))
	}
	if strings.Contains(r.out.String(), "Confirmed") {
		t.Fatalf("output:\n%s", r.out.String())
	}
	r.checkClean(t, err)
}

func TestAccountCommandInterruptedAtEveryPoint(t *testing.T) {
	for name, at := range map[string]int{"at the confirmation": 1, "at the password": 2} {
		r := newAccountRun(t, "yes")
		r.terminal.lines = r.terminal.lines[:at-1]
		r.terminal.onPrompt = func(n int) {
			if n == at {
				r.signals <- os.Interrupt
			}
		}
		err := r.command.run()
		if !errors.Is(err, errAccountCancelled) || len(r.keeper.cancelled) != 1 || len(r.keeper.typed) != 0 {
			t.Errorf("%s: %v, cancelled %d", name, err, len(r.keeper.cancelled))
		}
		r.checkClean(t, err)
	}
	// Ctrl+C while Keeper checks the right password withdraws the confirmation.
	r := newAccountRun(t, "yes", accountTestPassword)
	r.keeper.onConfirm = func() { r.signals <- os.Interrupt }
	err := r.command.run()
	if !errors.Is(err, errAccountCancelled) || len(r.keeper.cancelled) != 1 || strings.Contains(r.out.String(), "Confirmed") {
		t.Errorf("during the check: %v, cancelled %d", err, len(r.keeper.cancelled))
	}
}

func TestAccountCommandExpires(t *testing.T) {
	r := newAccountRun(t, "yes")
	r.now = time.Unix(1_800_000_899, 900_000_000)
	err := r.command.run()
	if !errors.Is(err, errAccountExpired) || len(r.keeper.typed) != 0 || !strings.Contains(r.out.String(), "Do not type the rest of the password. Press Enter.") {
		t.Fatalf("expired at the password prompt: %v\n%s", err, r.out.String())
	}
	r.checkClean(t, err)

	r = newAccountRun(t, "yes", accountTestPassword)
	r.now = time.Unix(1_800_000_900, 0)
	if err := r.command.run(); !errors.Is(err, errAccountExpired) || len(r.terminal.prompts) != 0 {
		t.Fatalf("already expired: %v", err)
	}
}

func TestAccountCommandWithoutAValidRequestAsksNothing(t *testing.T) {
	r := newAccountRun(t, "yes", accountTestPassword)
	r.keeper.readErr = &localrpc.OperatorCommandError{Code: "not_found", Message: "x"}
	if err := r.command.run(); !errors.Is(err, errAccountNothingOpen) || len(r.terminal.prompts) != 0 {
		t.Fatalf("nothing open: %v", err)
	}
	for name, token := range map[string]string{"malformed": "x", "another basis": reissueVectorRequests(t)[0]} {
		r = newAccountRun(t, "yes", accountTestPassword)
		r.keeper.data.ChallengeToken = token
		if err := r.command.run(); err == nil || len(r.terminal.prompts) != 0 || r.out.Len() != 0 {
			t.Errorf("%s: %v\n%s", name, err, r.out.String())
		}
	}
	// A check that failed for another reason is no wrong password.
	r = newAccountRun(t, "yes", accountTestPassword)
	r.keeper.confirmErr = &localrpc.OperatorCommandError{Code: "storage_failure", Message: "x"}
	err := r.command.run()
	if err == nil || len(r.keeper.cancelled) != 1 || strings.Contains(r.out.String(), "Confirmed") || strings.Contains(r.out.String(), "not the DragPass password") {
		t.Fatalf("a failed check: %v\n%s", err, r.out.String())
	}
	r.checkClean(t, err)
}

// A password given as an argument is refused and not repeated.
func TestAccountCommandTakesNoArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"other"}, {"replace-recovery-key", accountTestPassword}, {"replace-recovery-key", "--password=" + accountTestPassword}} {
		var out bytes.Buffer
		err := runAccountCommand(args, &out)
		if err == nil || !strings.Contains(err.Error(), "usage: dragpass-keeper account replace-recovery-key") {
			t.Fatalf("%d arguments: %v", len(args), err)
		}
		if strings.Contains(err.Error()+out.String(), accountTestPassword) {
			t.Fatal("the refusal repeats the argument")
		}
	}
}

// A line longer than any password Keeper takes stays longer than that.
func TestTerminalLineKeepsThatItWasTooLong(t *testing.T) {
	for length, want := range map[int]int{4096: 4096, 4097: 4097, 5000: 4097} {
		line := readTerminalLine(strings.NewReader(strings.Repeat("a", length) + "\n").Read)
		if line.err != nil || line.length != want {
			t.Errorf("%d bytes: length %d, %v", length, line.length, line.err)
		}
		line.destroy()
	}
}

// A Windows console answers in UTF-16; Keeper takes the password as UTF-8.
func TestConsoleUnitsBecomeUTF8(t *testing.T) {
	const typed = "pä가😀\r\n"
	units := utf16.Encode([]rune(typed))
	line := readTerminalLine(utf8FromUTF16(func() (uint16, error) {
		if len(units) == 0 {
			return 0, io.EOF
		}
		unit := units[0]
		units = units[1:]
		return unit, nil
	}))
	if line.err != nil || string(line.bytes()) != "pä가😀\r" {
		t.Fatalf("line of %d bytes, %v", line.length, line.err)
	}
	line.destroy()
}
