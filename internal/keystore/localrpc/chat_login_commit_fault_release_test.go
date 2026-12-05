//go:build !keeper_e2e

package localrpc

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/keychain"
)

// Without the keeper_e2e tag the commit fault file means nothing: the commit
// runs to the end and the file is neither read nor removed.
func TestReleaseCommitIgnoresTheE2EFaultFile(t *testing.T) {
	armed := filepath.Join(t.TempDir(), "chat-login-commit-fault")
	t.Setenv("KEEPER_E2E_CHAT_LOGIN_COMMIT_FAULT_FILE", armed)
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
	if state, _ := keychain.ReadChatLogin(s.app.Store); state.Committing || state.Generation == "" {
		t.Fatal("a release commit stopped on the fault file")
	}
	if _, err := os.Stat(armed); err != nil {
		t.Fatalf("a release commit touched the fault file: %v", err)
	}
}
