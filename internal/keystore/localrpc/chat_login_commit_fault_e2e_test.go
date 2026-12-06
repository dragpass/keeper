//go:build keeper_e2e

package localrpc

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/keychain"
)

// lv122: the browser E2E run needs a real Keeper left with an interrupted
// chat login commit. In E2E mode, creating the fault file arms one fault: the
// next commit stops right after it saved Committing=true, and consumes it.
func TestE2EArmedCommitFaultLeavesOneInterruptedCommit(t *testing.T) {
	armed := filepath.Join(t.TempDir(), "chat-login-commit-fault")
	t.Setenv("KEEPER_E2E_CHAT_LOGIN_COMMIT_FAULT_FILE", armed)
	t.Setenv("KEEPER_E2E_MODE", "1")
	s := newTestServer(t)
	keys := routeKeypair(t)
	if err := keychain.SavePublicKey(s.app.Store, keys.PublicKey); err != nil {
		t.Fatal(err)
	}
	token, csrf := openTestSession(t, s)
	// Not armed yet: this commit runs to the end.
	old := loginForFence(t, s, token, csrf, "AAAAAAAAAAAAAAAAAAAAAA", "")
	before, _ := keychain.ReadChatLogin(s.app.Store)
	const intent = "BBBBBBBBBBBBBBBBBBBBBB"
	_, prepared, _ := callRoute(t, s, token, csrf, "/v1/account/chat-session/prepare", map[string]any{
		"intent_id": intent, "predecessor_generation": old, "after_sequence": before.PreparationSequence,
	})
	if !prepared.Success {
		t.Fatal("prepare failed")
	}
	if err := os.WriteFile(armed, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	commit := map[string]string{"intent_id": intent, "account_id": routeOwner, "alias": "alice"}
	_, interrupted, _ := callRoute(t, s, token, csrf, "/v1/account/chat-session/commit", commit)
	if interrupted.Success {
		t.Fatal("the armed fault did not interrupt the commit")
	}
	if interrupted.ErrorCode != "storage_failure" {
		t.Fatalf("interrupted commit answered %q, want storage_failure", interrupted.ErrorCode)
	}
	journal, err := keychain.ReadChatLogin(s.app.Store)
	if err != nil || !journal.Committing || journal.PendingID != intent ||
		journal.CommitAccountID != routeOwner || journal.Generation != old {
		t.Fatal("the commit did not stop with Committing=true on the predecessor")
	}
	if _, err := os.Stat(armed); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the fault file was not consumed: %v", err)
	}
	for _, generation := range []string{old, journal.PendingGeneration} {
		claim := callFencedRoute(t, s, token, csrf, generation, "", "/v1/chat/runtime/claim",
			map[string]any{"holder_id": routeHolder, "sequence": 1})
		if claim.Success || claim.ErrorCode != "chat_session_binding_required" {
			t.Fatal("chat was admitted over the interrupted commit")
		}
	}

	// One shot: the same intent now finishes with its own generation.
	_, retried, _ := callRoute(t, s, token, csrf, "/v1/account/chat-session/commit", commit)
	if !retried.Success {
		t.Fatal("the fault fired twice")
	}
	if after, _ := keychain.ReadChatLogin(s.app.Store); after.Committing || after.Generation != journal.PendingGeneration {
		t.Fatal("the retried commit did not install the pending generation")
	}
}

// Outside E2E mode (KEEPER_E2E_MODE unset) the file arms nothing.
func TestE2EBuildOutsideE2EModeIgnoresTheCommitFaultFile(t *testing.T) {
	armed := filepath.Join(t.TempDir(), "chat-login-commit-fault")
	t.Setenv("KEEPER_E2E_CHAT_LOGIN_COMMIT_FAULT_FILE", armed)
	t.Setenv("KEEPER_E2E_MODE", "")
	if err := os.WriteFile(armed, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t)
	keys := routeKeypair(t)
	if err := keychain.SavePublicKey(s.app.Store, keys.PublicKey); err != nil {
		t.Fatal(err)
	}
	token, csrf := openTestSession(t, s)
	loginForFence(t, s, token, csrf, "AAAAAAAAAAAAAAAAAAAAAA", "")
	if _, err := os.Stat(armed); err != nil {
		t.Fatalf("a commit outside E2E mode consumed the fault file: %v", err)
	}
}
