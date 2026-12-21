//go:build windows

package chatstate

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// A failed replace names its call and keeps the Windows error (lv206): the
// bare errno text alone ("Access is denied.") did not say which call of a
// send had refused.
func TestReplaceStateFileNamesItsFailure(t *testing.T) {
	dir := t.TempDir()
	err := replaceStateFile(filepath.Join(dir, "no-such-temp"), filepath.Join(dir, "record"))
	if err == nil {
		t.Fatal("a replace from a missing file succeeded")
	}
	if !strings.Contains(err.Error(), "replace chat state file") {
		t.Fatalf("the failure does not name its call: %q", err)
	}
	if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		t.Fatalf("the Windows error is lost: %v", err)
	}
}
