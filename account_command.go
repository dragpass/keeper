package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/dragpass/keeper/internal/keystore/localrpc"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// `dragpass-keeper account replace-recovery-key` is where a person who no
// longer has the recovery key of their account confirms a new one with the
// DragPass password (docs/protocol.md, "Recovery key re-issue"). The running
// Keeper checks the password. This command never asks for, shows or receives a
// recovery key.

var (
	errAccountUsage = errors.New("usage: dragpass-keeper account replace-recovery-key\n" +
		"It takes no arguments. Never put a password on a command line; the command asks for it")
	errAccountNothingOpen = errors.New("no request for a new recovery key is waiting. Start it in the security settings " +
		"of the DragPass app and run this command again")
	errAccountCancelled    = errors.New("cancelled. Your recovery key was not replaced; start again in the DragPass app if you need to")
	errAccountExpired      = errors.New("the request has expired. Your recovery key was not replaced; start again in the DragPass app")
	errAccountTooManyTries = errors.New("five passwords did not match. The request was cancelled and your recovery key was not replaced; " +
		"start again in the DragPass app. A password longer than one line of this terminal takes (1,024 bytes on macOS) cannot be typed here")
)

type accountKeeper interface {
	ReadReissue() (proto.AccountCommandReissueReadData, error)
	ConfirmReissue(challengeID string, password []byte) (proto.AccountCommandReissueConfirmData, error)
	CancelReissue(challengeID string) error
}

type accountCommand struct {
	keeper      accountKeeper
	terminal    operatorTerminal
	out         io.Writer
	interrupted <-chan os.Signal
	now         func() time.Time
	expiredWait time.Duration
}

// runAccountCommand handles `dragpass-keeper account replace-recovery-key`.
func runAccountCommand(args []string, out io.Writer) error {
	if len(args) != 1 || args[0] != "replace-recovery-key" {
		return errAccountUsage
	}
	return withTerminalCommand(openPasswordTerminal, func(t terminalCommand) error {
		return (&accountCommand{
			keeper: t.keeper, terminal: t.terminal, out: out, interrupted: t.interrupted, now: time.Now, expiredWait: commandExpiredWait,
		}).run()
	})
}

func (c *accountCommand) run() error {
	data, err := c.keeper.ReadReissue()
	var refusal *localrpc.OperatorCommandError
	if errors.As(err, &refusal) && refusal.Code == "not_found" {
		return errAccountNothingOpen
	}
	if err != nil {
		return fmt.Errorf("could not read the request: %w", err)
	}
	// Keeper verified the server signature and the account when the request
	// was opened. What is shown below is parsed from those bytes.
	request, err := proto.ParseRecoveryKeyReissueRequest(data.ChallengeToken)
	if err != nil {
		return fmt.Errorf("the request is malformed: %w", err)
	}
	if request.Basis != proto.RecoveryKeyReissueBasisPassword {
		return errors.New("the request is not one for the password")
	}
	expires := time.Unix(request.ExpiresAt, 0)
	if !c.now().Before(expires) {
		return errAccountExpired
	}
	deadline := time.NewTimer(expires.Sub(c.now()))
	defer deadline.Stop()
	defer c.terminal.Restore()

	err = c.answer(data, request, deadline.C)
	if err != nil {
		// Any end but these two leaves the request open, or confirmed when the
		// person pressed Ctrl+C during the check.
		if !errors.Is(err, errAccountExpired) && !errors.Is(err, errAccountTooManyTries) {
			_ = c.keeper.CancelReissue(request.ChallengeID)
		}
		return err
	}
	fmt.Fprintf(c.out, "Confirmed. Go back to the DragPass app now. It shows the new recovery key, and\n"+
		"you must save it there before %s.\n", operatorClock(expires))
	return nil
}

func (c *accountCommand) answer(data proto.AccountCommandReissueReadData, request proto.RecoveryKeyReissueRequest, deadline <-chan time.Time) error {
	session := commandSession{
		out: c.out, interrupted: c.interrupted, now: func() time.Time { return c.now() }, expiredWait: c.expiredWait,
		typing: "the password", cancelled: errAccountCancelled, expired: errAccountExpired,
	}
	fmt.Fprint(c.out, accountRequestText(data, request))
	line, err := session.wait(c.terminal.ReadLine(`Type "yes" to continue: `, false), deadline)
	if err != nil {
		return err
	}
	confirmed := bytes.EqualFold(bytes.TrimSpace(line.bytes()), []byte("yes"))
	line.destroy()
	if !confirmed {
		return errAccountCancelled
	}
	fmt.Fprintln(c.out)
	for {
		typed := c.terminal.ReadLine("DragPass password (not shown as you type): ", true)
		line, err := session.wait(typed, deadline)
		if errors.Is(err, errAccountExpired) {
			session.discardRest(typed)
		}
		// The typed line break is not echoed either.
		fmt.Fprintln(c.out)
		if err != nil {
			return err
		}
		// A Windows console ends the line with both characters.
		result, err := c.keeper.ConfirmReissue(request.ChallengeID, bytes.TrimSuffix(line.bytes(), []byte{'\r'}))
		line.destroy()
		if stop := session.stopped(time.Unix(request.ExpiresAt, 0)); stop != nil {
			return stop
		}
		if err != nil {
			return fmt.Errorf("Keeper could not check the password: %w", err)
		}
		if result.Confirmed {
			return nil
		}
		fmt.Fprint(c.out, "That is not the DragPass password of this account.")
		if result.TriesLeft < 1 {
			fmt.Fprintln(c.out)
			return errAccountTooManyTries
		}
		fmt.Fprintf(c.out, " Tries left: %d.\n", result.TriesLeft)
	}
}

// accountRequestText is what the person decides on. A page can tell people to
// run this command, so the text says what it does and not only what to type.
// The account id comes from the signed request. The alias is the one of this
// device's sign-in, which Keeper stores only as lowercase letters, digits and
// . _ -, so neither can move the cursor.
func accountRequestText(data proto.AccountCommandReissueReadData, r proto.RecoveryKeyReissueRequest) string {
	replaced := ""
	if data.ReplacedOpenedAt != 0 {
		replaced = fmt.Sprintf("This request replaced another one, opened at %s. If you did not start\n"+
			"twice, somebody else did: answer no.\n\n", operatorClock(time.Unix(data.ReplacedOpenedAt, 0)))
	}
	return fmt.Sprintf(`DragPass Keeper: replace your recovery key without the current one

  Account   %s (%s...)
  Expires   %s

The DragPass app will get a new recovery key for this account, and the
current one will stop working. Whoever sees the new key can take over the
account. Continue only if you started this in the DragPass app yourself.

Nobody from DragPass will ask you to run this command.

%sRequest code: %s
Continue only if the DragPass app shows the same request code.

`, data.Alias, r.AccountID[:4], operatorClock(time.Unix(r.ExpiresAt, 0)), replaced, operatorRequestCode(r.ChallengeID))
}
