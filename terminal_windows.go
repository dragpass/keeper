package main

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/windows"
)

// golang.org/x/sys does not wrap this one.
var procFlushConsoleInputBuffer = windows.NewLazySystemDLL("kernel32.dll").NewProc("FlushConsoleInputBuffer")

// consoleTerminal reads the process's own console.
type consoleTerminal struct {
	in    windows.Handle
	saved uint32
}

func openTTY(in, out *os.File) (operatorTerminal, error) {
	t := &consoleTerminal{in: windows.Handle(in.Fd())}
	if windows.GetConsoleMode(t.in, &t.saved) != nil {
		return nil, errNotATerminal
	}
	// The person must see what they prove, so the text may not go elsewhere.
	var unused uint32
	if windows.GetConsoleMode(windows.Handle(out.Fd()), &unused) != nil {
		return nil, errNotATerminal
	}
	return t, nil
}

func (t *consoleTerminal) ReadLine(prompt string, hidden bool) <-chan terminalLine {
	result := make(chan terminalLine, 1)
	mode := t.saved | windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT
	if hidden {
		mode &^= windows.ENABLE_ECHO_INPUT
	} else {
		mode |= windows.ENABLE_ECHO_INPUT
	}
	if err := windows.SetConsoleMode(t.in, mode); err != nil {
		result <- terminalLine{err: fmt.Errorf("prepare the console: %w", err)}
		return result
	}
	// What was typed before the prompt may have been echoed.
	t.flush()
	fmt.Fprint(os.Stdout, prompt)
	go func() {
		// ReadFile would answer in the console's code page, in which a
		// password with other than ASCII characters is another password.
		result <- readTerminalLine(utf8FromUTF16(func() (uint16, error) {
			var unit uint16
			var n uint32
			if err := windows.ReadConsole(t.in, &unit, 1, &n, nil); err != nil {
				return 0, err
			}
			if n != 1 {
				return 0, io.EOF
			}
			return unit, nil
		}))
	}()
	return result
}

// Restore flushes first: a key typed but not entered must not reach the
// shell's prompt.
func (t *consoleTerminal) Restore() {
	t.flush()
	_ = windows.SetConsoleMode(t.in, t.saved)
}

func (t *consoleTerminal) flush() { _, _, _ = procFlushConsoleInputBuffer.Call(uintptr(t.in)) }
