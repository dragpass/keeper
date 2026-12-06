package localrpc

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/keychain"
)

// lv78 partial binding: until an authenticated recovery can prove the
// original login's authority ended, a fresh login must neither rebase over an
// interrupted commit nor discard it, and the original intent must stay
// completable with the generation it was prepared with.
func TestFreshLoginOverAnInterruptedCommitNeitherRebasesNorDiscardsIt(t *testing.T) {
	s := newTestServer(t)
	keys := routeKeypair(t)
	if err := keychain.SavePublicKey(s.app.Store, keys.PublicKey); err != nil {
		t.Fatal(err)
	}
	token, csrf := openTestSession(t, s)
	old := loginForFence(t, s, token, csrf, "AAAAAAAAAAAAAAAAAAAAAA", "")
	before, _ := keychain.ReadChatLogin(s.app.Store)
	const original = "BBBBBBBBBBBBBBBBBBBBBB"
	_, prepared, _ := callRoute(t, s, token, csrf, "/v1/account/chat-session/prepare", map[string]any{
		"intent_id": original, "predecessor_generation": old, "after_sequence": before.PreparationSequence,
	})
	if !prepared.Success {
		t.Fatal("prepare failed")
	}
	store := s.app.Store
	s.app.Store = &chatLoginWriteFault{SecretStore: store, target: config.AccountBinding}
	commit := map[string]string{"intent_id": original, "account_id": routeOwner, "alias": "alice"}
	if _, interrupted, _ := callRoute(t, s, token, csrf, "/v1/account/chat-session/commit", commit); interrupted.Success {
		t.Fatal("fault was not injected")
	}
	s.app.Store = store
	journal, err := keychain.ReadChatLogin(store)
	if err != nil || !journal.Committing || journal.PendingID != original || journal.CommitAccountID != routeOwner {
		t.Fatal("setup did not leave an interrupted commit")
	}

	// A fresh login of the same account from a new paired session prepares
	// its own intent from the status it reads, as the App does.
	freshToken, freshCSRF := openTestSession(t, s)
	_, status, _ := callRoute(t, s, freshToken, freshCSRF, "/v1/account/chat-session/status", map[string]any{})
	var seen struct {
		Generation          string `json:"generation"`
		PreparationSequence uint64 `json:"preparation_sequence"`
	}
	if !status.Success || json.Unmarshal(status.Data, &seen) != nil {
		t.Fatal("status failed")
	}
	const fresh = "CCCCCCCCCCCCCCCCCCCCCC"
	_, rebased, _ := callRoute(t, s, freshToken, freshCSRF, "/v1/account/chat-session/prepare", map[string]any{
		"intent_id": fresh, "predecessor_generation": seen.Generation, "after_sequence": seen.PreparationSequence,
	})
	if rebased.Success || rebased.ErrorCode != "chat_session_superseded" {
		t.Fatal("a fresh login prepared over an interrupted commit")
	}
	_, skipped, _ := callRoute(t, s, freshToken, freshCSRF, "/v1/account/chat-session/commit", map[string]string{
		"intent_id": fresh, "account_id": routeOwner, "alias": "alice",
	})
	if skipped.Success {
		t.Fatal("a fresh login committed over an interrupted commit")
	}
	if after, err := keychain.ReadChatLogin(store); err != nil || !reflect.DeepEqual(after, journal) {
		t.Fatal("a fresh login changed the interrupted journal")
	}
	for _, generation := range []string{old, journal.PendingGeneration} {
		claim := callFencedRoute(t, s, freshToken, freshCSRF, generation, "", "/v1/chat/runtime/claim",
			map[string]any{"holder_id": routeHolder, "sequence": 1})
		if claim.Success || claim.ErrorCode != "chat_session_binding_required" {
			t.Fatal("chat was admitted over an interrupted commit")
		}
	}

	// The original intent still completes, with the generation it was given.
	_, recovered, _ := callRoute(t, s, freshToken, freshCSRF, "/v1/account/chat-session/commit", commit)
	var done struct {
		Generation string `json:"generation"`
	}
	if !recovered.Success || json.Unmarshal(recovered.Data, &done) != nil || done.Generation != journal.PendingGeneration {
		t.Fatal("the original intent no longer completes with its own generation")
	}
}
