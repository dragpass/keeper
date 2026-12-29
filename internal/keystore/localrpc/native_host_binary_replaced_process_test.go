package localrpc

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// lv220 through the release entry point: a real host says in its ping
// when the file it was started from has been replaced, and does not send
// the field otherwise.

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	in, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

func pingData(t *testing.T, h *nativeHost, id string) map[string]any {
	t.Helper()
	resp := askHost(t, h, `{"action":"ping","request_id":"`+id+`"}`)
	if !resp.Success {
		t.Fatalf("ping: %+v\n%s", resp, h.stderr.String())
	}
	data, ok := resp.Data.(map[string]any)
	if !ok {
		t.Fatalf("ping data is %T", resp.Data)
	}
	return data
}

// keeperCopy puts a copy of the built Keeper under dir and answers its path.
func keeperCopy(t *testing.T, dir, name string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	binary := filepath.Join(dir, name)
	copyFile(t, builtKeeper(t), binary)
	return binary
}

// replaceBinary is the upgrade: the new file is written beside the old one
// and renamed into place. A running process keeps the old file.
func replaceBinary(t *testing.T, binary string, content []byte) {
	t.Helper()
	next := binary + ".new"
	if err := os.WriteFile(next, content, 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		// A running image cannot be renamed over; it can be moved away.
		if err := os.Rename(binary, binary+".old"); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Rename(next, binary); err != nil {
		t.Fatal(err)
	}
}

// A proxy has no process App until it takes over, and the record of its
// own binary used to be made only then: a proxy whose file had been
// replaced meanwhile took the new file for its own, answered its hash and
// never said that it was replaced. After an upgrade the owner is dropped
// first, so an old proxy taking its address is the normal order.
func TestProxyThatTakesOverSaysThatItsBinaryWasReplaced(t *testing.T) {
	dir := t.TempDir()
	address := freeLoopbackAddress(t)
	owner := startNativeHostFrom(t, keeperCopy(t, dir, "owner-keeper"), dir, address)
	started := pingData(t, owner, "o1")["hash"]
	proxyBinary := keeperCopy(t, dir, "proxy-keeper")
	proxy := startNativeHostFrom(t, proxyBinary, dir, address)
	pingData(t, proxy, "p1")

	replaceBinary(t, proxyBinary, []byte("a newer Keeper"))

	// The owner's browser connection ends; the proxy takes the address
	// with its next frame.
	if err := owner.stdin.Close(); err != nil {
		t.Fatal(err)
	}
	gone := make(chan struct{})
	go func() { _ = owner.wait(); close(gone) }()
	select {
	case <-gone:
	case <-time.After(10 * time.Second):
		t.Fatalf("the owner still runs\n%s", owner.stderr.String())
	}
	data := pingData(t, proxy, "p2")
	// The proxy logs the takeover before it serves the frame, so its process
	// has written the line by now. The test's copy of the process's standard
	// error is filled by a goroutine of os/exec, which nothing orders before
	// the read of the answer above: wait for the line instead of reading at
	// once (a loaded runner read an empty buffer here, lv249).
	tookOver := func() bool { return strings.Contains(proxy.stderr.String(), "this host took its address") }
	deadline := time.Now().Add(10 * time.Second)
	for !tookOver() {
		if time.Now().After(deadline) {
			t.Fatalf("the proxy did not take over\n%s", proxy.stderr.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if data["hash"] != started {
		t.Fatalf("hash = %v after the takeover, the process runs %v", data["hash"], started)
	}
	if data["binary_replaced"] != true {
		t.Fatalf("binary_replaced = %v from a proxy that took over on a replaced file\n%s",
			data["binary_replaced"], proxy.stderr.String())
	}
}

func TestNativeHostPingSaysWhenItsBinaryWasReplaced(t *testing.T) {
	dir := t.TempDir()
	binary := keeperCopy(t, dir, "dragpass-keeper")
	host := startNativeHostFrom(t, binary, dir, freeLoopbackAddress(t))

	if _, sent := pingData(t, host, "before")["binary_replaced"]; sent {
		t.Fatalf("a host on its own binary sent binary_replaced\n%s", host.stderr.String())
	}

	replaceBinary(t, binary, []byte("a newer Keeper"))

	if replaced := pingData(t, host, "after")["binary_replaced"]; replaced != true {
		t.Fatalf("binary_replaced = %v after the file was replaced\n%s", replaced, host.stderr.String())
	}
}
