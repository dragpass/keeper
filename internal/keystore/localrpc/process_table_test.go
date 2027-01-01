//go:build darwin || linux

package localrpc

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

// processEntry is one process as the system lists it.
type processEntry struct {
	parent int
	zombie bool // ended and not yet reaped
}

// processTable asks the system itself and not ps: ps is setuid root on macOS,
// and a process under sandbox-exec, as in the local macOS gate, may not start
// a setuid program. A test that cannot look fails; it never reads that as "no
// such process".
func processTable(t *testing.T) map[int]processEntry {
	t.Helper()
	table, err := readProcessTable()
	if err != nil {
		t.Fatalf("read the process table: %v", err)
	}
	if _, found := table[os.Getpid()]; !found {
		t.Fatal("the process table does not list this test")
	}
	return table
}

func TestProcessTableFollowsAChildToItsEnd(t *testing.T) {
	child := exec.Command("sleep", "60")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	pid := child.Process.Pid
	reaped := false
	t.Cleanup(func() {
		if !reaped {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	})
	if entry, found := processTable(t)[pid]; !found || entry.zombie || entry.parent != os.Getpid() {
		t.Fatalf("a running child: %+v, found %v", entry, found)
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the ended child to be a zombie", 5*time.Second, func() bool { return processTable(t)[pid].zombie })
	_ = child.Wait()
	reaped = true
	if entry, found := processTable(t)[pid]; found && entry.parent == os.Getpid() {
		t.Fatalf("a reaped child is still listed: %+v", entry)
	}
}
