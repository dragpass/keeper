package localrpc

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/proto"
)

// Every bind that rebuilds a request copies the label of the wrap it copies.
func TestAppBindsForwardTheWrapLabel(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		bind  func() (any, error)
		label func(bound any) string
	}{
		"rewrap-for-member": {func() (any, error) {
			return bindMemberRewrap(nil, ctx, &appMemberRewrap{OwnerAccountID: routeOwner, OtherAccountID: routePeer, WrappingAlg: "label"})
		}, func(b any) string { return b.(proto.DEKRewrapForMemberRequest).WrappingAlg }},
		"rewrap-for-many": {func() (any, error) {
			return bindManyRewrap(nil, ctx, &appManyRewrap{OwnerAccountID: routeOwner, Recipients: []appManyRecipient{{AccountID: routePeer}}, WrappingAlg: "label"})
		}, func(b any) string { return b.(proto.DEKUnwrapAndRewrapForManyRequest).WrappingAlg }},
		"member re-grant": {func() (any, error) {
			return bindArchiveRewrap(nil, ctx, &appArchiveRewrap{OwnerAccountID: routeOwner, RecipientAccountID: routePeer, RecipientPublicKey: "key", WrappingAlg: "label"})
		}, func(b any) string { return b.(proto.ArchiveUnwrapAndRewrapRequest).WrappingAlg }},
		"handoff": {func() (any, error) {
			return bindArchiveRewrap(nil, ctx, &appArchiveRewrap{OwnerAccountID: routeOwner, ArchiveRecipientAccountID: routePeer, AccountArchivePublicKey: "key", WrappingAlg: "label"})
		}, func(b any) string { return b.(proto.ArchiveUnwrapAndRewrapRequest).WrappingAlg }},
		"combine": {func() (any, error) {
			return bindQuorumCombine(nil, ctx, &appQuorumCombine{OwnerAccountID: routeOwner, Recipients: []proto.DEKRewrapRecipient{{AccountID: routePeer}}, WrappingAlg: "label", RewrappedShares: []proto.RewrappedShareInput{{WrappingAlg: "+share"}}})
		}, func(b any) string {
			r := b.(proto.ArchiveQuorumCombineAndRewrapRequest)
			return strings.TrimSuffix(r.WrappingAlg+r.RewrappedShares[0].WrappingAlg, "+share")
		}},
	} {
		bound, err := c.bind()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := c.label(bound); got != "label" {
			t.Errorf("%s forwards %q", name, got)
		}
	}
}

// A route that takes a wrap answers a missing or unknown label as its action
// does, naming the field. The rotation and the staged re-grant read a key
// from the store while they bind; here there is none to read, which they
// answer with 400, so the label was checked first.
func TestAppRoutesRefuseAWrapWithoutAKnownLabel(t *testing.T) {
	server, _ := newChatTestServer(t)
	session, csrf := openTestSession(t, server)
	login := archiveRouteLogin(t, server, routeOwner)
	member := routeKeypair(t)
	shares := func(label map[string]any) []any {
		bad := map[string]any{"wrapped_key": "AA==", "ciphertext": "AA=="}
		for key, value := range label {
			bad[key] = value
		}
		return []any{map[string]any{"wrapped_key": "AA==", "ciphertext": "AA==", "wrapping_alg": envelopeLabel}, bad}
	}
	with := func(body, label map[string]any) map[string]any {
		for key, value := range label {
			body[key] = value
		}
		return body
	}
	for name, c := range map[string]struct {
		path, field string
		body        func(label map[string]any) map[string]any
	}{
		"account key rotation": {"/v1/account-key/rotate/rewrap-group-dek", "wrapping_alg", func(l map[string]any) map[string]any {
			return with(map[string]any{"wrapped_for_me_b64": "AA=="}, l)
		}},
		"recovery": {"/v1/auth/recovery/rewrap-group-dek", "wrapping_alg", func(l map[string]any) map[string]any {
			return with(map[string]any{"encrypted_group_dek": "AA=="}, l)
		}},
		"member": {"/v1/group-dek/rewrap-for-member", "wrapping_alg", func(l map[string]any) map[string]any {
			return with(map[string]any{"wrapped_for_me_b64": "AA==", "other_public_key": member.PublicKey, "owner_account_id": routeOwner, "other_account_id": routePeer}, l)
		}},
		"many": {"/v1/group-dek/rewrap-for-many", "wrapping_alg", func(l map[string]any) map[string]any {
			return with(map[string]any{"wrapped_for_me_b64": "AA==", "owner_account_id": routeOwner, "recipients": []any{map[string]any{"public_key": member.PublicKey}}}, l)
		}},
		"prepare": {"/v1/group-dek/rewrap-prepare", "wrapping_alg", func(l map[string]any) map[string]any {
			return map[string]any{"operation": "member_invite", "source_kind": "stored_member", "session_issued_at_nanos": "1", "member": with(map[string]any{"wrapped_for_me_b64": "AA=="}, l)}
		}},
		"staged archive key": {"/v1/archive/archive_unwrap_and_rewrap", "wrapping_alg", func(l map[string]any) map[string]any {
			return with(map[string]any{"wrapped_for_archive_b64": "AA==", "to_staged_archive_key": true, "owner_account_id": routeOwner}, l)
		}},
		"combine": {"/v1/archive/archive_quorum_combine_and_rewrap", "wrapping_alg", func(l map[string]any) map[string]any {
			return with(map[string]any{"app_login": login, "wrapped_old_dek_b64": "AA==", "rewrapped_shares": shares(map[string]any{"wrapping_alg": envelopeLabel}),
				"owner_account_id": routeOwner, "recipients": []any{map[string]any{"account_id": routePeer, "public_key": member.PublicKey}}}, l)
		}},
		"combine share": {"/v1/archive/archive_quorum_combine_and_rewrap", "rewrapped_shares[1].wrapping_alg", func(l map[string]any) map[string]any {
			return map[string]any{"app_login": login, "wrapped_old_dek_b64": "AA==", "wrapping_alg": wrapLabel, "rewrapped_shares": shares(l),
				"owner_account_id": routeOwner, "recipients": []any{map[string]any{"account_id": routePeer, "public_key": member.PublicKey}}}
		}},
		"rotation prepare": {"/v1/archive/archive_quorum_rotation_prepare", "shares[1].wrapping_alg", func(l map[string]any) map[string]any {
			return map[string]any{"app_login": login, "session_issued_at_nanos": "1", "request": map[string]any{"shares": shares(l)}}
		}},
		"rotation": {"/v1/archive/archive_quorum_combine_to_staged", "shares[1].wrapping_alg", func(l map[string]any) map[string]any {
			return map[string]any{"app_login": login, "request": map[string]any{"shares": shares(l)}}
		}},
		"share prepare": {"/v1/archive/archive_share_prepare", "wrapping_alg", func(l map[string]any) map[string]any {
			return map[string]any{"session_issued_at_nanos": "1", "request": with(map[string]any{"wrapped_key": "AA==", "ciphertext": "AA=="}, l)}
		}},
		"share rewrap": {"/v1/archive/archive_share_rewrap", "wrapping_alg", func(l map[string]any) map[string]any {
			return with(map[string]any{"wrapped_key": "AA==", "ciphertext": "AA=="}, l)
		}},
		"proof prepare": {"/v1/archive/archive_share_proof_prepare", "wrapping_alg", func(l map[string]any) map[string]any {
			return map[string]any{"session_issued_at_nanos": "1", "request": with(map[string]any{"wrapped_key": "AA==", "ciphertext": "AA==", "proof_key_alg": proofKeyLabel}, l)}
		}},
		"open proof": {"/v1/archive/archive_share_open_proof", "wrapping_alg", func(l map[string]any) map[string]any {
			return with(map[string]any{"wrapped_key": "AA==", "ciphertext": "AA==", "proof_key_alg": proofKeyLabel}, l)
		}},
	} {
		for _, label := range []map[string]any{{}, {"wrapping_alg": ""}, {"wrapping_alg": "x"}} {
			code, result, body := callRoute(t, server, session, csrf, c.path, c.body(label))
			encoded, _ := json.Marshal(c.field + ": is not a known wrap label")
			if code != http.StatusOK || result.Success || result.ErrorCode != "validation_error" || !strings.Contains(body, string(encoded)) {
				t.Errorf("%s with %v: %d %s", name, label, code, body)
			}
		}
	}
	// The same two binds with a known label reach the store and find nothing.
	for path, body := range map[string]map[string]any{
		"/v1/account-key/rotate/rewrap-group-dek": {"wrapped_for_me_b64": "AA==", "wrapping_alg": wrapLabel},
		"/v1/archive/archive_unwrap_and_rewrap":   {"wrapped_for_archive_b64": "AA==", "wrapping_alg": wrapLabel, "to_staged_archive_key": true, "owner_account_id": routeOwner},
	} {
		if code, _, _ := callRoute(t, server, session, csrf, path, body); code != http.StatusBadRequest {
			t.Errorf("%s with nothing staged: %d", path, code)
		}
	}
}
