package main

import (
	"errors"
	"io"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/awnumar/memguard"
)

var errNotATerminal = errors.New("this command must run in a terminal window: it reads a recovery key or password only from the keyboard, " +
	"never from a pipe, a file or an argument, and its text must stay on the screen. " +
	"On Windows use PowerShell, Command Prompt or Windows Terminal")

// readTerminalLine reads up to the line break, byte by byte and straight into
// protected memory, so no other buffer of this process holds the line. A line
// that does not fit is cut, which neither a recovery key nor a password Keeper
// takes survives unnoticed (terminalLineMax).
func readTerminalLine(read func(one []byte) (int, error)) terminalLine {
	line := terminalLine{buffer: memguard.NewBuffer(terminalLineMax)}
	for {
		at := min(line.length, terminalLineMax-1)
		slot := line.buffer.Bytes()[at : at+1]
		n, err := read(slot)
		if err != nil || n != 1 {
			line.destroy()
			if err == nil {
				err = io.EOF
			}
			return terminalLine{err: err}
		}
		if slot[0] == '\n' {
			return line
		}
		if line.length < terminalLineMax {
			line.length++
		}
	}
}

// utf8FromUTF16 gives the UTF-8 bytes of a console that answers in UTF-16
// units, one at a time as readTerminalLine asks for them.
func utf8FromUTF16(next func() (uint16, error)) func(one []byte) (int, error) {
	var encoded [utf8.UTFMax]byte
	pending := encoded[:0]
	return func(one []byte) (int, error) {
		if len(pending) == 0 {
			unit, err := next()
			if err != nil {
				return 0, err
			}
			char := rune(unit)
			if utf16.IsSurrogate(char) {
				low, err := next()
				if err != nil {
					return 0, err
				}
				char = utf16.DecodeRune(char, rune(low))
			}
			pending = encoded[:utf8.EncodeRune(encoded[:], char)]
		}
		one[0], pending[0], pending = pending[0], 0, pending[1:]
		return 1, nil
	}
}
