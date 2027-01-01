package main

import (
	"errors"
	"io"

	"github.com/awnumar/memguard"
)

var errNotATerminal = errors.New("this command must run in a terminal window: it reads the recovery key only from the keyboard, " +
	"never from a pipe, a file or an argument, and its text must stay on the screen. " +
	"On Windows use PowerShell, Command Prompt or Windows Terminal")

// readTerminalLine reads up to the line break, byte by byte and straight into
// protected memory, so no other buffer of this process holds the line. A line
// that does not fit is cut, which no recovery key survives unnoticed.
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
