//go:build keeper_e2e

package keychain

import (
	"errors"
	"os"
)

// The browser E2E run (lv122) needs a real Keeper left with an interrupted
// chat login commit. In E2E mode, KEEPER_E2E_CHAT_LOGIN_COMMIT_FAULT_FILE
// names a file; creating it arms one fault, which stops the next
// CommitChatLogin right after it saved Committing=true and removes the file.
// Only a keeper_e2e build has this file; a release build refuses the
// variable at start (main) and check-release-no-e2e rejects a binary that
// carries its name.
const e2eChatLoginCommitFaultEnvVar = "KEEPER_E2E_CHAT_LOGIN_COMMIT_FAULT_FILE"

var errE2EChatLoginCommitFault = errors.New("e2e chat login commit fault: stopped after the committing fence")

// interruptChatLoginCommit consumes an armed fault. Removing the file is the
// one-shot step: only the commit whose remove succeeds stops.
func interruptChatLoginCommit() error {
	path := os.Getenv(e2eChatLoginCommitFaultEnvVar)
	if path == "" || os.Getenv("KEEPER_E2E_MODE") != "1" {
		return nil
	}
	if err := os.Remove(path); err != nil {
		return nil
	}
	return errE2EChatLoginCommitFault
}
