//go:build !windows

package localrpc

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

// lv216: a Chrome-launched host whose output the browser closed ends in
// order when it next writes an answer. It used to be killed by SIGPIPE at
// that write (Go ends a program that writes to a broken pipe on descriptor
// 1 unless the program handles the signal): no exit line, no purge of the
// protected memory, and whatever else the process was doing cut where it
// was. The browser closes both pipes when the extension drops its port, so
// a host with a frame in flight met this instead of the end of its input.

// writeFrame sends one frame and does not wait for an answer.
func writeFrame(t *testing.T, h *nativeHost, frame string) {
	t.Helper()
	var length [4]byte
	binary.LittleEndian.PutUint32(length[:], uint32(len(frame)))
	if _, err := h.stdin.Write(append(length[:], frame...)); err != nil {
		t.Fatalf("write a frame: %v\n%s", err, h.stderr.String())
	}
}

// endedInOrder fails the test unless the host exited by itself with status
// 0 and said that its connection was closed.
func endedInOrder(t *testing.T, h *nativeHost, who string) {
	t.Helper()
	if !waitForExit(t, h, 10*time.Second) {
		t.Fatalf("%s still runs 10 s after its connection closed\n%s", who, h.stderr.String())
	}
	if err := h.wait(); err != nil {
		t.Fatalf("%s did not exit with status 0: %v\n%s", who, err, h.stderr.String())
	}
	if !strings.Contains(h.stderr.String(), "closed the connection") {
		t.Fatalf("%s did not log that its connection was closed\n%s", who, h.stderr.String())
	}
}

func TestOwnerNativeHostEndsInOrderWhenItsOutputIsClosed(t *testing.T) {
	dir := t.TempDir()
	address := freeLoopbackAddress(t)
	owner := startNativeHost(t, dir, address)
	if resp := askHost(t, owner, `{"action":"ping","request_id":"o1"}`); !resp.Success {
		t.Fatalf("owner ping: %+v\n%s", resp, owner.stderr.String())
	}

	// The browser's side of the output goes; the input stays open, so the
	// host learns of it only when it writes.
	if err := owner.stdout.Close(); err != nil {
		t.Fatal(err)
	}
	writeFrame(t, owner, `{"action":"ping","request_id":"o2"}`)

	endedInOrder(t, owner, "the owner host")
	if addressAnswersHealth(address) {
		t.Fatal("the address still answers after its owner ended")
	}
}

// A proxy whose input ended says so too: it used to end without a line, so
// its log did not tell an orderly end from a death.
func TestProxyNativeHostSaysSoWhenItsInputEnds(t *testing.T) {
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

	if err := proxy.stdin.Close(); err != nil {
		t.Fatal(err)
	}

	endedInOrder(t, proxy, "the proxy host")
}

func TestProxyNativeHostEndsInOrderWhenItsOutputIsClosed(t *testing.T) {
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

	if err := proxy.stdout.Close(); err != nil {
		t.Fatal(err)
	}
	writeFrame(t, proxy, `{"action":"ping","request_id":"p2"}`)

	endedInOrder(t, proxy, "the proxy host")
	// The owner is untouched.
	if resp := askHost(t, owner, `{"action":"ping","request_id":"o2"}`); !resp.Success {
		t.Fatalf("owner ping after the proxy ended: %+v\n%s", resp, owner.stderr.String())
	}
}
