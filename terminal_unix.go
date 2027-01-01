//go:build darwin || linux

package main

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sync"

	"golang.org/x/sys/unix"
)

// ttyTerminal reads the process's own terminal. golang.org/x/term is not
// vendored; the two ioctls it would use are.
type ttyTerminal struct {
	in    int
	saved unix.Termios
	// continued is open from the first hidden prompt until Restore.
	continued chan os.Signal
	// mu keeps the echo from going off again after Restore.
	mu sync.Mutex
}

func openTTY(in, out *os.File) (operatorTerminal, error) {
	saved, err := unix.IoctlGetTermios(int(in.Fd()), ioctlGetTermios)
	if err != nil {
		return nil, errNotATerminal
	}
	// The person must see what they prove, so the text may not go elsewhere.
	if _, err := unix.IoctlGetTermios(int(out.Fd()), ioctlGetTermios); err != nil {
		return nil, errNotATerminal
	}
	return &ttyTerminal{in: int(in.Fd()), saved: *saved}, nil
}

func (t *ttyTerminal) ReadLine(prompt string, hidden bool) <-chan terminalLine {
	result := make(chan terminalLine, 1)
	if hidden {
		t.keepHidden()
	}
	// The flushing form drops what was typed before the prompt, which the
	// terminal may have echoed.
	if err := t.setMode(hidden); err != nil {
		result <- terminalLine{err: fmt.Errorf("prepare the terminal: %w", err)}
		return result
	}
	fmt.Fprint(os.Stdout, prompt)
	go func() { result <- readTerminalLine(func(one []byte) (int, error) { return readRetry(t.in, one) }) }()
	return result
}

func (t *ttyTerminal) setMode(hidden bool) error {
	mode := t.saved
	if hidden {
		mode.Lflag &^= unix.ECHO | unix.ECHONL
	}
	mode.Lflag |= unix.ICANON | unix.ISIG
	mode.Iflag |= unix.ICRNL
	return unix.IoctlSetTermios(t.in, ioctlSetTermiosFlush, &mode)
}

// keepHidden covers a command that is stopped and brought back by a shell
// with job control: bash and zsh turn the echo on for it, and the key would
// show. Ctrl+Z is ignored. A SIGSTOP cannot be, so the echo goes off again when
// the command continues. SIGTTIN and SIGTTOU keep stopping the command: in the
// background it must neither read the terminal nor change its mode.
func (t *ttyTerminal) keepHidden() {
	if t.continued != nil {
		return
	}
	signal.Ignore(unix.SIGTSTP)
	continued := make(chan os.Signal, 1)
	t.continued = continued
	signal.Notify(continued, unix.SIGCONT)
	go func() {
		for range continued {
			t.hideAgain()
		}
	}()
}

func (t *ttyTerminal) hideAgain() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.continued != nil {
		_ = t.setMode(true)
	}
}

// Restore uses the flushing form too: a key typed but not entered must not
// reach the shell's prompt.
func (t *ttyTerminal) Restore() {
	t.mu.Lock()
	defer t.mu.Unlock()
	_ = unix.IoctlSetTermios(t.in, ioctlSetTermiosFlush, &t.saved)
	if t.continued != nil {
		signal.Stop(t.continued)
		close(t.continued)
		t.continued = nil
		signal.Reset(unix.SIGTSTP)
	}
}

func readRetry(fd int, one []byte) (int, error) {
	for {
		n, err := unix.Read(fd, one)
		if !errors.Is(err, unix.EINTR) {
			return n, err
		}
	}
}
