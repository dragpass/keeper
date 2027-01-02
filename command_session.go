package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/awnumar/memguard"
	"github.com/dragpass/keeper/internal/keystore/localrpc"
	"github.com/dragpass/keeper/internal/keystore/localsecret"
	"github.com/dragpass/keeper/internal/keystore/proc"
)

// What the two commands share in which a person types a secret:
// `operator recovery-key` and `account replace-recovery-key`.

// terminalLineMax holds the longest password Keeper takes (4096 bytes) and one
// byte more, so that a longer line is refused and not cut to one that fits. An
// RK24 with any separators a person would type fits too.
const terminalLineMax = 4097

// commandExpiredWait is how long an expired command keeps the echo off and
// waits for Enter, for a person who still types.
const commandExpiredWait = 30 * time.Second

// terminalLine is one typed line. The caller destroys buffer.
type terminalLine struct {
	buffer *memguard.LockedBuffer
	length int
	err    error
}

func (l terminalLine) bytes() []byte { return l.buffer.Bytes()[:l.length] }

func (l terminalLine) destroy() {
	if l.buffer != nil {
		l.buffer.Destroy()
	}
}

// operatorTerminal is the person's own terminal. ReadLine prints prompt and
// delivers one line; hidden turns the echo off first. Restore puts the
// terminal back and drops what was typed but not read.
type operatorTerminal interface {
	ReadLine(prompt string, hidden bool) <-chan terminalLine
	Restore()
}

// terminalCommand is what a command needs from its surroundings.
type terminalCommand struct {
	terminal    operatorTerminal
	keeper      *localrpc.OperatorCommand
	interrupted <-chan os.Signal
}

// withTerminalCommand opens the terminal, proves the running Keeper and runs
// the command.
func withTerminalCommand(openTerminal func() (operatorTerminal, error), run func(terminalCommand) error) error {
	// Before anything else, so a secret piped into the command is never read.
	terminal, err := openTerminal()
	if err != nil {
		return err
	}
	if !localRPCEnabled(os.Getenv) {
		return errors.New("an e2e Keeper needs an isolated local secret directory for this command")
	}
	address, err := localrpc.Address(e2eModeEnabled(os.Getenv), os.Getenv)
	if err != nil {
		return err
	}
	secret, err := localsecret.Load()
	if err != nil {
		return fmt.Errorf("could not read the Keeper local secret; is Keeper set up for this user? %w", err)
	}
	keeper, err := localrpc.DialOperatorCommand(address, secret)
	if errors.Is(err, localrpc.ErrOperatorCommandNoKeeper) {
		return errors.New("Keeper is not running. Open the DragPass app and run this command again")
	}
	if err != nil {
		return fmt.Errorf("could not reach this user's Keeper: %w", err)
	}
	if err := proc.DisableCoreDumps(); err != nil {
		log.Printf("Warning: Failed to disable core dumps: %v", err)
	}
	// Every signal that would end the process has to restore the echo first.
	interrupted := make(chan os.Signal, 1)
	signal.Notify(interrupted, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(interrupted)
	defer memguard.Purge()
	return run(terminalCommand{terminal: terminal, keeper: keeper, interrupted: interrupted})
}

// commandSession waits for a person who may also interrupt the command or be
// too late. typing names what they type; cancelled and expired are the
// command's own errors for the two ends.
type commandSession struct {
	out                io.Writer
	interrupted        <-chan os.Signal
	now                func() time.Time
	expiredWait        time.Duration
	typing             string
	cancelled, expired error
}

// wait takes a line, or ends at a signal, at the request's expiry or at the
// end of the input.
func (s commandSession) wait(typed <-chan terminalLine, deadline <-chan time.Time) (terminalLine, error) {
	select {
	case line := <-typed:
		if line.err != nil {
			line.destroy()
			return terminalLine{}, s.cancelled
		}
		return line, nil
	case <-s.interrupted:
		return terminalLine{}, s.cancelled
	case <-deadline:
		return terminalLine{}, s.expired
	}
}

// discardRest takes the rest of a secret that was half typed when the request
// expired. A command that ended at once would leave it to the shell, which
// shows it and may keep it in its history.
func (s commandSession) discardRest(typed <-chan terminalLine) {
	fmt.Fprintf(s.out, "\n\nThe request has expired. Do not type the rest of %s. Press Enter.\n", s.typing)
	limit := time.NewTimer(s.expiredWait)
	defer limit.Stop()
	select {
	case line := <-typed:
		line.destroy()
	case <-s.interrupted:
	case <-limit.C:
	}
}

// stopped looks once more after the check of a typed secret, which takes a
// moment: Ctrl+C in it means no.
func (s commandSession) stopped(expires time.Time) error {
	if !s.now().Before(expires) {
		return s.expired
	}
	select {
	case <-s.interrupted:
		return s.cancelled
	default:
		return nil
	}
}
