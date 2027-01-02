package localrpc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// Quorum combine on the App route takes only pin-carrying recipients, each
// naming its account; Keeper judges them before it reassembles anything.
func TestArchiveQuorumCombineRouteTakesOnlyPinnedRecipients(t *testing.T) {
	server, _ := newChatTestServer(t)
	store := server.app.Store.(*testdouble.MemorySecretStore)
	session, csrf := openTestSession(t, server)

	archive := routeKeypair(t)
	_ = keychain.SaveArchivePrivateKey(store, archive.PrivateKey)
	_ = keychain.SaveArchivePublicKey(store, archive.PublicKey)
	// archive_key_split refuses without a signed split decision, so the test
	// builds the session-wrapped shares directly from the archive key.
	if err := keychain.SavePublicKey(store, archive.PublicKey); err != nil {
		t.Fatal(err)
	}
	binding, _, err := keychain.SetAccountBinding(store, routeOwner, "owner", true)
	if err != nil {
		t.Fatal(err)
	}
	begun := server.app.HandleAppRequest(context.Background(), session, "", []byte(`{"action":"archive_session_begin","payload":{"org_id":"`+routeOnlyOrg+`","app_login":{"account_id":"`+binding.AccountID+`","generation":"`+binding.ChatStateGeneration+`"}}}`))
	var sessionData proto.ArchiveSessionBeginResponseData
	if !begun.Success {
		t.Fatal("session begin:", begun.ErrorCode)
	}
	if err := remarshal(begun.Data, &sessionData); err != nil {
		t.Fatal(err)
	}
	sessionPub, _ := cryptotest.ParsePublicKey(sessionData.SessionPublicKey)
	split, err := crypto.SplitSecret([]byte(archive.PrivateKey), 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	shares := make([]map[string]string, 2)
	for i, share := range split {
		wrappedKey, ciphertext, err := crypto.HybridWrap(cryptotest.Public(sessionPub), crypto.SerializeShare(share))
		if err != nil {
			t.Fatal(err)
		}
		shares[i] = map[string]string{"wrapped_key": wrappedKey, "ciphertext": ciphertext, "wrapping_alg": envelopeLabel}
	}
	archivePub, _ := cryptotest.ParsePublicKey(archive.PublicKey)
	wrappedOld, _ := crypto.EncryptData(cryptotest.Public(archivePub), make([]byte, 32))
	member, stranger := routeKeypair(t), routeKeypair(t)
	combine := func(extra map[string]any) (int, routeResult, string) {
		payload := map[string]any{
			"app_login":        map[string]string{"account_id": binding.AccountID, "generation": binding.ChatStateGeneration},
			"rewrapped_shares": shares,
			"wrapping_alg":     wrapLabel, "wrapped_old_dek_b64": base64.StdEncoding.EncodeToString(wrappedOld),
		}
		for key, value := range extra {
			payload[key] = value
		}
		return callRoute(t, server, session, csrf, "/v1/archive/archive_quorum_combine_and_rewrap", payload)
	}
	pinned := func(key string) map[string]any {
		return map[string]any{
			"owner_account_id": routeOwner,
			"recipients":       []map[string]any{{"account_id": routePeer, "public_key": key}},
		}
	}
	if code, result, body := combine(pinned(member.PublicKey)); code != http.StatusOK || result.Success || result.ErrorCode != "not_found" {
		t.Fatalf("unsigned combine: %d %s", code, body)
	}
	if code, result, body := combine(pinned(stranger.PublicKey)); code != http.StatusOK || result.ErrorCode != "not_found" || strings.Contains(body, "encrypted_group_dek") {
		t.Fatalf("combine to a changed key: %d %s", code, body)
	}
	for name, extra := range map[string]map[string]any{
		"the flat list":        {"recipient_public_keys": []string{member.PublicKey}},
		"no owner":             {"recipients": []map[string]any{{"account_id": routePeer, "public_key": member.PublicKey}}},
		"an unnamed recipient": {"owner_account_id": routeOwner, "recipients": []map[string]any{{"public_key": member.PublicKey}}},
		"no recipients":        {"owner_account_id": routeOwner, "recipients": []map[string]any{}},
	} {
		if code, _, _ := combine(extra); code != http.StatusBadRequest {
			t.Fatalf("combine with %s: %d", name, code)
		}
	}
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The re-grant route hands the member's encryption key and its statement to
// the handler, and refuses them for the two archive-key targets.
func TestArchiveRewrapRouteTakesAnEncryptionKeyOnlyForAMember(t *testing.T) {
	bound, err := bindArchiveRewrap(nil, context.Background(), &appArchiveRewrap{
		WrappedForArchiveB64: "eA==", RecipientPublicKey: "signing", OwnerAccountID: routeOwner, RecipientAccountID: routePeer,
		RecipientEncryptionPublicKey: "encryption", RecipientEncryptionKeySignature: "signature",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := bound.(proto.ArchiveUnwrapAndRewrapRequest); got.RecipientEncryptionPublicKey != "encryption" || got.RecipientEncryptionKeySignature != "signature" {
		t.Fatalf("the route dropped the encryption key or its signature: %+v", got)
	}
	for name, in := range map[string]*appArchiveRewrap{
		"handoff": {
			WrappedForArchiveB64: "eA==", AccountArchivePublicKey: "archive", OwnerAccountID: routeOwner,
			ArchiveRecipientAccountID: routePeer, RecipientEncryptionPublicKey: "encryption",
		},
		"rotation": {
			WrappedForArchiveB64: "eA==", ToStagedArchiveKey: true, OwnerAccountID: routeOwner, RecipientEncryptionKeySignature: "signature",
		},
	} {
		if _, err := bindArchiveRewrap(nil, context.Background(), in); !errors.Is(err, errAppRouteRefused) {
			t.Fatalf("%s with an encryption key: %v, want refused", name, err)
		}
	}
}
