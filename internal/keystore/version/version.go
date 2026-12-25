// Package version exposes the keeper binary version constant and the
// SHA-256 / absolute-path of the running keeper binary.
//
// LoadBinaryInfo() must be called once at startup (main.go) so that
// HandlePing can echo BinaryHash and BinaryPath back to the Extension.
package version

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
)

// Version must match the vX.Y.Z release tag. CI enforces this invariant.
const Version = "0.0.62"

var (
	BinaryHash string
	BinaryPath string
)

// binaryAtStart is what the file at BinaryPath was when it was hashed.
var binaryAtStart os.FileInfo

func LoadBinaryInfo() error {
	var err error
	BinaryPath, err = os.Executable()
	if err != nil {
		return err
	}

	file, err := os.Open(BinaryPath)
	if err != nil {
		return err
	}
	defer file.Close()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return err
	}
	BinaryHash = hex.EncodeToString(hasher.Sum(nil))
	// From the open file, so it describes the file that was hashed. It
	// also has to be: on Windows a FileInfo from os.Stat reads the file's
	// identity by path only when it is compared, and would then name the
	// file that replaced this one.
	if info, err := file.Stat(); err == nil {
		binaryAtStart = info
	}

	return nil
}

// BinaryReplaced reports that the file this process was started from is no
// longer the one at BinaryPath (lv220). A Chrome-launched host lives as
// long as its browser connection, so after an upgrade the old process goes
// on answering; ping says so, and the Extension then starts a new host.
// Nothing is hashed here: the path is looked at once per call.
func BinaryReplaced() bool {
	return replacedSince(BinaryPath, binaryAtStart)
}

// replacedSince compares the file now at path with start. Another file by
// identity, size or modification time counts, and so does a missing one
// (an installer removed the old version's directory). A path that cannot
// be looked at for another reason says nothing, and neither does a process
// that has no start record.
func replacedSince(path string, start os.FileInfo) bool {
	if start == nil {
		return false
	}
	now, err := os.Stat(path)
	if err != nil {
		return os.IsNotExist(err)
	}
	return !os.SameFile(start, now) ||
		now.Size() != start.Size() ||
		!now.ModTime().Equal(start.ModTime())
}
