//go:build !windows

package localrpc

import (
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// lv210 O5: a Chrome-launched host ends on SIGTERM. It ignored the signal:
// the signal context stopped only the App RPC listener and the sweeper,
// and the Native Messaging loop went on, so an owner kept its process with
// no listener and a service manager or a person could not stop a host
// without SIGKILL.

// waitForExit reports whether the host's process ended within the wait. It
// looks at the process without reaping it: the harness cleanup of
// startNativeHost is the one caller of cmd.Wait, and a second Wait beside it
// can leave a failing test hanging.
func waitForExit(t *testing.T, h *nativeHost, within time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if hostHasExited(h) {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return hostHasExited(h)
}

// hostHasExited is true once the process is gone or is a zombie waiting to
// be reaped (its state letter in ps is Z).
func hostHasExited(h *nativeHost) bool {
	out, err := exec.Command("ps", "-o", "stat=", "-p", strconv.Itoa(h.cmd.Process.Pid)).Output()
	state := strings.TrimSpace(string(out))
	return err != nil || state == "" || strings.HasPrefix(state, "Z")
}

func TestOwnerNativeHostEndsOnSIGTERM(t *testing.T) {
	dir := t.TempDir()
	address := freeLoopbackAddress(t)
	owner := startNativeHost(t, dir, address)
	if resp := askHost(t, owner, `{"action":"ping","request_id":"o1"}`); !resp.Success {
		t.Fatalf("owner ping: %+v\n%s", resp, owner.stderr.String())
	}

	if err := owner.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if !waitForExit(t, owner, 10*time.Second) {
		t.Fatalf("the owner host still runs 10 s after SIGTERM\n%s", owner.stderr.String())
	}
	if strings.Contains(owner.stderr.String(), "panic") {
		t.Fatalf("the owner host panicked on SIGTERM\n%s", owner.stderr.String())
	}
	if addressAnswersHealth(address) {
		t.Fatal("the address still answers after its owner ended")
	}
}

func TestProxyNativeHostEndsOnSIGTERM(t *testing.T) {
	dir := t.TempDir()
	address := freeLoopbackAddress(t)
	owner := startNativeHost(t, dir, address)
	if resp := askHost(t, owner, `{"action":"ping","request_id":"o1"}`); !resp.Success {
		t.Fatalf("owner ping: %+v\n%s", resp, owner.stderr.String())
	}
	proxy := startNativeHost(t, dir, address)
	if resp := askHost(t, proxy, `{"action":"ping","request_id":"p1"}`); !resp.Success {
		t.Fatalf("proxy ping: %+v\n%s", resp, proxy.stderr.String())
	}

	if err := proxy.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if !waitForExit(t, proxy, 10*time.Second) {
		t.Fatalf("the proxy host still runs 10 s after SIGTERM\n%s", proxy.stderr.String())
	}
	// The owner is untouched.
	if resp := askHost(t, owner, `{"action":"ping","request_id":"o2"}`); !resp.Success {
		t.Fatalf("owner ping after the proxy ended: %+v\n%s", resp, owner.stderr.String())
	}
}
