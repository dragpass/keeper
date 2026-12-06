package localrpc

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// lv75: a normal App logout ends the chat login generation it names. After
// it, a fresh caller of the profile can no longer claim the lease or run a
// gated action under that generation, until the next sign-in commits.

func endChatLogin(t *testing.T, s *Server, token, csrf, account, generation string) routeResult {
	t.Helper()
	code, result, body := callRoute(t, s, token, csrf, "/v1/account/chat-session/end",
		map[string]string{"account_id": account, "generation": generation})
	if code != http.StatusOK {
		t.Fatalf("chat login end: %d %s", code, body)
	}
	return result
}

func settled(t *testing.T, result routeResult) bool {
	t.Helper()
	var data struct {
		Settled bool `json:"settled"`
	}
	if !result.Success || json.Unmarshal(result.Data, &data) != nil {
		return false
	}
	return data.Settled
}

func claimEpoch(t *testing.T, result routeResult) string {
	t.Helper()
	var data struct {
		Epoch string `json:"epoch"`
	}
	_ = json.Unmarshal(result.Data, &data)
	return data.Epoch
}

func TestChatLoginEndRefusesClaimsAndGatedActionsOfTheEndedGeneration(t *testing.T) {
	s := newTestServer(t)
	keys := routeKeypair(t)
	_ = keychain.SavePublicKey(s.app.Store, keys.PublicKey)
	token, csrf := openTestSession(t, s)
	generation := loginForFence(t, s, token, csrf, "AAAAAAAAAAAAAAAAAAAAAA", "")
	// The logging-out tab held the lease before logout.
	grant := callFencedRoute(t, s, token, csrf, generation, "", "/v1/chat/runtime/claim", map[string]any{"holder_id": routeHolder, "sequence": 1})
	if !grant.Success {
		t.Fatal("claim before logout failed")
	}
	epoch := claimEpoch(t, grant)
	bindingBefore, _, _ := keychain.GetAccountBinding(s.app.Store)

	if !settled(t, endChatLogin(t, s, token, csrf, routeOwner, generation)) {
		t.Fatal("chat login end was not settled")
	}

	// A fresh tab of the profile: a new paired session, the same generation.
	fresh, freshCSRF := openTestSession(t, s)
	claim := callFencedRoute(t, s, fresh, freshCSRF, generation, "", "/v1/chat/runtime/claim", map[string]any{"holder_id": routeHolder, "sequence": 2})
	if claim.Success || claim.ErrorCode != "chat_session_binding_required" {
		t.Fatalf("claim after the end was not refused: %+v", claim)
	}
	// The lease granted before the end runs nothing either, a permit-only
	// action included.
	for _, path := range []string{
		"/v1/chat/mls_leaf_abort",
		"/v1/chat/mls_group_discard_unaccepted",
		"/v1/chat/mls_conversation_forget_removed",
		"/v1/chat/mls_commit_discard_refused",
	} {
		refused := callFencedRoute(t, s, token, csrf, generation, epoch, path, map[string]any{})
		if refused.Success || refused.ErrorCode != "chat_session_binding_required" {
			t.Fatalf("%s after the end was not refused at admission: %+v", path, refused)
		}
	}
	// The Extension's account binding is left as it was.
	bindingAfter, _, _ := keychain.GetAccountBinding(s.app.Store)
	if bindingAfter != bindingBefore {
		t.Fatal("chat login end changed the account binding")
	}
	// A duplicate is settled and changes nothing.
	if !settled(t, endChatLogin(t, s, token, csrf, routeOwner, generation)) {
		t.Fatal("duplicate end was not settled")
	}
}

func TestChatLoginEndEndsOnlyTheNamedGeneration(t *testing.T) {
	s := newTestServer(t)
	keys := routeKeypair(t)
	_ = keychain.SavePublicKey(s.app.Store, keys.PublicKey)
	token, csrf := openTestSession(t, s)
	generation := loginForFence(t, s, token, csrf, "AAAAAAAAAAAAAAAAAAAAAA", "")
	for _, other := range []struct{ account, generation string }{
		{routeOwner, "BBBBBBBBBBBBBBBBBBBBBA"},
		{routePeer, generation},
	} {
		if !settled(t, endChatLogin(t, s, token, csrf, other.account, other.generation)) {
			t.Fatal("an end for another login was not settled as a no-op")
		}
	}
	claim := callFencedRoute(t, s, token, csrf, generation, "", "/v1/chat/runtime/claim", map[string]any{"holder_id": routeHolder, "sequence": 1})
	if !claim.Success {
		t.Fatalf("an end for another login ended this one: %+v", claim)
	}
}

func TestSignInAfterChatLoginEndCommitsANewGeneration(t *testing.T) {
	s := newTestServer(t)
	keys := routeKeypair(t)
	_ = keychain.SavePublicKey(s.app.Store, keys.PublicKey)
	token, csrf := openTestSession(t, s)
	old := loginForFence(t, s, token, csrf, "AAAAAAAAAAAAAAAAAAAAAA", "")
	if !settled(t, endChatLogin(t, s, token, csrf, routeOwner, old)) {
		t.Fatal("end not settled")
	}
	current := loginForFence(t, s, token, csrf, "BBBBBBBBBBBBBBBBBBBBBB", old)
	if current == "" || current == old {
		t.Fatal("sign-in did not commit a new generation")
	}
	grant := callFencedRoute(t, s, token, csrf, current, "", "/v1/chat/runtime/claim", map[string]any{"holder_id": routeHolder, "sequence": 1})
	if !grant.Success {
		t.Fatalf("claim of the new sign-in refused: %+v", grant)
	}
	admitted := callFencedRoute(t, s, token, csrf, current, claimEpoch(t, grant), "/v1/chat/mls_leaf_abort", map[string]any{})
	if !leaseAdmitted(proto.BaseResponse{Success: admitted.Success, ErrorCode: admitted.ErrorCode}) {
		t.Fatalf("the new sign-in was not admitted: %+v", admitted)
	}
}

func TestLateChatLoginEndLeavesANewerSignInAlone(t *testing.T) {
	s := newTestServer(t)
	keys := routeKeypair(t)
	_ = keychain.SavePublicKey(s.app.Store, keys.PublicKey)
	token, csrf := openTestSession(t, s)
	old := loginForFence(t, s, token, csrf, "AAAAAAAAAAAAAAAAAAAAAA", "")
	current := loginForFence(t, s, token, csrf, "BBBBBBBBBBBBBBBBBBBBBB", old)
	before, _ := keychain.ReadChatLogin(s.app.Store)
	if !settled(t, endChatLogin(t, s, token, csrf, routeOwner, old)) {
		t.Fatal("a late end was not settled as a no-op")
	}
	after, _ := keychain.ReadChatLogin(s.app.Store)
	if after.Generation != current || after.Ended != before.Ended || after.Ended {
		t.Fatal("a late end changed the newer sign-in")
	}
	grant := callFencedRoute(t, s, token, csrf, current, "", "/v1/chat/runtime/claim", map[string]any{"holder_id": routeHolder, "sequence": 1})
	if !grant.Success {
		t.Fatalf("a late end refused the newer sign-in: %+v", grant)
	}
}

func TestChatLoginEndDuringAnInterruptedCommitIsNotSettled(t *testing.T) {
	s := newTestServer(t)
	keys := routeKeypair(t)
	_ = keychain.SavePublicKey(s.app.Store, keys.PublicKey)
	token, csrf := openTestSession(t, s)
	generation := loginForFence(t, s, token, csrf, "AAAAAAAAAAAAAAAAAAAAAA", "")
	state, _ := keychain.ReadChatLogin(s.app.Store)
	state.Committing, state.CommitAccountID = true, routeOwner
	raw, _ := json.Marshal(state)
	if err := s.app.Store.Set(config.Service, "chat_login_fence_v1", string(raw)); err != nil {
		t.Fatal(err)
	}
	if settled(t, endChatLogin(t, s, token, csrf, routeOwner, generation)) {
		t.Fatal("an end during an interrupted commit was settled")
	}
	after, _ := keychain.ReadChatLogin(s.app.Store)
	if after.Ended {
		t.Fatal("an end during an interrupted commit was recorded")
	}
}

func TestChatLoginEndRejectsAMalformedRequest(t *testing.T) {
	s := newTestServer(t)
	token, csrf := openTestSession(t, s)
	for _, body := range []map[string]string{
		{"account_id": routeOwner},
		{"account_id": "not-a-uuid", "generation": "AAAAAAAAAAAAAAAAAAAAAA"},
		{"account_id": routeOwner, "generation": "short"},
	} {
		code, result, _ := callRoute(t, s, token, csrf, "/v1/account/chat-session/end", body)
		if code == http.StatusOK && result.Success {
			t.Fatalf("malformed end accepted: %v", body)
		}
	}
}
