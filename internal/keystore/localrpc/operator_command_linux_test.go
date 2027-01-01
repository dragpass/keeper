package localrpc

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Only Linux lets one process read the limits of another, so this is where
// the running command itself shows that it turned core dumps off.
func TestOperatorCommandTurnsCoreDumpsOff(t *testing.T) {
	p := startOperatorProcess(t)
	c := keyPromptOf(t, p, 10*time.Minute)
	limitOf := func(pid int) unix.Rlimit {
		t.Helper()
		var limit unix.Rlimit
		if err := unix.Prlimit(pid, unix.RLIMIT_CORE, nil, &limit); err != nil {
			t.Fatal(err)
		}
		return limit
	}
	if limitOf(c.shell).Max == 0 {
		t.Skip("core dumps are off for every process here, so the command's limit shows nothing")
	}
	if got := limitOf(c.commandPID(t)); got.Cur != 0 || got.Max != 0 {
		t.Fatalf("core dump limit = %+v", got)
	}
}
