package localrpc

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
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

func TestNativeHostPingSaysWhenItsBinaryWasReplaced(t *testing.T) {
	dir := t.TempDir()
	name := "dragpass-keeper"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	binary := filepath.Join(dir, name)
	copyFile(t, builtKeeper(t), binary)
	host := startNativeHostFrom(t, binary, dir, freeLoopbackAddress(t))

	if _, sent := pingData(t, host, "before")["binary_replaced"]; sent {
		t.Fatalf("a host on its own binary sent binary_replaced\n%s", host.stderr.String())
	}

	// The upgrade: the new file is written beside the old one and renamed
	// into place. The running process keeps the old file.
	next := binary + ".new"
	copyFile(t, builtKeeper(t), next)
	if runtime.GOOS == "windows" {
		// A running image cannot be renamed over; it can be moved away.
		if err := os.Rename(binary, binary+".old"); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Rename(next, binary); err != nil {
		t.Fatal(err)
	}

	if replaced := pingData(t, host, "after")["binary_replaced"]; replaced != true {
		t.Fatalf("binary_replaced = %v after the file was replaced\n%s", replaced, host.stderr.String())
	}
}
