//go:build darwin || linux

package main

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// ttyTerminal reads the process's own terminal. golang.org/x/term is not
// vendored; the two ioctls it would use are.
type ttyTerminal struct {
	in    int
	saved unix.Termios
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
	mode := t.saved
	if hidden {
		mode.Lflag &^= unix.ECHO | unix.ECHONL
	}
	mode.Lflag |= unix.ICANON | unix.ISIG
	mode.Iflag |= unix.ICRNL
	// The flushing form drops what was typed before the prompt, which the
	// terminal may have echoed.
	if err := unix.IoctlSetTermios(t.in, ioctlSetTermiosFlush, &mode); err != nil {
		result <- terminalLine{err: fmt.Errorf("prepare the terminal: %w", err)}
		return result
	}
	fmt.Fprint(os.Stdout, prompt)
	go func() { result <- readTerminalLine(func(one []byte) (int, error) { return readRetry(t.in, one) }) }()
	return result
}

// Restore uses the flushing form too: a key typed but not entered must not
// reach the shell's prompt.
func (t *ttyTerminal) Restore() {
	_ = unix.IoctlSetTermios(t.in, ioctlSetTermiosFlush, &t.saved)
}

func readRetry(fd int, one []byte) (int, error) {
	for {
		n, err := unix.Read(fd, one)
		if !errors.Is(err, unix.EINTR) {
			return n, err
		}
	}
}
