//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"
)

// handleBrokenPipe makes a write to a pipe nobody reads return an error
// (lv216). Without it Go ends the program with SIGPIPE when that write is
// on descriptor 1, which is where a host writes its Native Messaging
// answers: the browser closes both pipes when the extension drops its port,
// and a host answering a frame at that moment died with no exit line and
// no purge of its protected memory. The channel is never read; asking for
// the signal is what changes the write.
func handleBrokenPipe() {
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
}
