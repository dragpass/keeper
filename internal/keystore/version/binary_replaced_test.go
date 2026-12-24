package version

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// lv220: a host lives as long as its browser connection, so a Keeper that
// was upgraded keeps answering from the old process. ping says when the
// file the process started from is no longer the one at its path.

func writeBinary(t *testing.T, path, content string) os.FileInfo {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	// From the open file, as LoadBinaryInfo takes it: on Windows a FileInfo
	// from os.Stat reads the file's identity by path only when it is asked
	// for, which would be the file that replaced this one.
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestReplacedSinceIsFalseForTheFileTheProcessStartedFrom(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keeper")
	start := writeBinary(t, path, "v1")
	if replacedSince(path, start) {
		t.Fatal("an untouched file was reported as replaced")
	}
}

func TestReplacedSinceIsTrueForAnotherFileAtThePath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keeper")
	start := writeBinary(t, path, "v1")

	// An installer writes the new file beside the old one and renames it
	// into place; same size here, so only its identity tells them apart.
	next := filepath.Join(dir, "keeper.new")
	writeBinary(t, next, "v2")
	if err := os.Chtimes(next, start.ModTime(), start.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, path); err != nil {
		t.Fatal(err)
	}
	if !replacedSince(path, start) {
		t.Fatal("another file at the path was not reported")
	}
}

func TestReplacedSinceIsTrueForAFileRewrittenInPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keeper")
	start := writeBinary(t, path, "v1")

	if err := os.WriteFile(path, []byte("v2 is longer"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !replacedSince(path, start) {
		t.Fatal("a file of another size was not reported")
	}

	if err := os.WriteFile(path, []byte("v3"), 0o755); err != nil {
		t.Fatal(err)
	}
	later := start.ModTime().Add(time.Hour)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}
	if !replacedSince(path, start) {
		t.Fatal("a file of the same size written later was not reported")
	}
}

func TestReplacedSinceIsTrueForARemovedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keeper")
	start := writeBinary(t, path, "v1")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if !replacedSince(path, start) {
		t.Fatal("a removed file was not reported")
	}
}

// A process that could not read its own file at start has nothing to
// compare with and never says that it was replaced.
func TestReplacedSinceIsFalseWithoutAStart(t *testing.T) {
	if replacedSince(filepath.Join(t.TempDir(), "absent"), nil) {
		t.Fatal("a process without a start record reported a replacement")
	}
}

func TestBinaryReplacedIsFalseForTheRunningTestBinary(t *testing.T) {
	if err := LoadBinaryInfo(); err != nil {
		t.Fatal(err)
	}
	if BinaryReplaced() {
		t.Fatal("the running binary was reported as replaced")
	}
}
