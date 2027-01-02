package localrpc

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	keepercrypto "github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/recoverykey"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

const (
	routeOwner = "11111111-1111-4111-8111-111111111111"
	routePeer  = "22222222-2222-4222-8222-222222222222"
)

type routeResult struct {
	Success   bool            `json:"success"`
	Error     string          `json:"error"`
	ErrorCode string          `json:"error_code"`
	Data      json.RawMessage `json:"data"`
}

func callRoute(t *testing.T, server *Server, session, csrf, path string, body any) (int, routeResult, string) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	response := localRequest(server, http.MethodPost, path, string(raw), session, csrf)
	var result routeResult
	if response.Code == http.StatusOK {
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatalf("%s answer: %v", path, err)
		}
	}
	return response.Code, result, response.Body.String()
}

func routeKeypair(t *testing.T) *keepercrypto.KeyPair {
	t.Helper()
	pair, err := keepercrypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

// encryptionOf is the encryption pair of a test account, which is made as its
// signing pair.
func encryptionOf(signingPublicPEM string) *keepercrypto.KeyPair {
	return testdouble.EncryptionPairOf(signingPublicPEM)
}

// bundleOf is the plaintext of that account's recovery_wrapped_keeper.
func bundleOf(t *testing.T, signing *keepercrypto.KeyPair) []byte {
	t.Helper()
	bundle, err := recoverykey.BuildBundle([]byte(signing.PrivateKey), []byte(encryptionOf(signing.PublicKey).PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

func wrapTo(t *testing.T, publicKeyPEM string, secret []byte) string {
	t.Helper()
	key, err := cryptotest.ParsePublicKey(publicKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := keepercrypto.EncryptData(cryptotest.Public(key), secret)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(wrapped)
}

func openWith(t *testing.T, privateKeyPEM, wrappedB64 string) []byte {
	t.Helper()
	key, err := cryptotest.ParsePrivateKey(privateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(wrappedB64)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := keepercrypto.DecryptData(cryptotest.Private(key), raw)
	if err != nil {
		t.Fatalf("does not open: %v", err)
	}
	return opened
}

// The whole App recovery through the typed routes: nothing active changes
// until the server's session code opens with the staged key, and the group
// DEK rewrap lands on this Keeper's promoted key.
func TestAppRecoveryRoutesStageThenPromote(t *testing.T) {
	server := newTestServer(t)
	server.app.ServerKeyVerifier = testdouble.AlwaysOKVerifier{}
	store := server.app.Store.(*testdouble.MemorySecretStore)
	session, csrf := openTestSession(t, server)

	const alias, rk, newRK = "alice", "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ", "ZYXW-VUTS-RQPN-MLKJ-HGFE-DCBA"
	old := routeKeypair(t)
	_, wrapKey, err := recoverykey.Derive([]byte(rk), alias, recoverykey.Version)
	if err != nil {
		t.Fatal(err)
	}
	wrappedOld, err := keepercrypto.AESGCMEncryptBase64(rand.Reader, wrapKey, bundleOf(t, old))
	if err != nil {
		t.Fatal(err)
	}
	before := store.Snapshot()

	code, begin, body := callRoute(t, server, session, csrf, "/v1/auth/recovery/begin",
		map[string]string{"alias": alias, "recovery_key": rk})
	if code != http.StatusOK || !begin.Success || strings.Contains(body, rk) {
		t.Fatalf("begin: %d %s", code, body)
	}
	var beginData proto.AuthRecoveryBeginResponseData
	_ = json.Unmarshal(begin.Data, &beginData)

	code, prepared, body := callRoute(t, server, session, csrf, "/v1/auth/recovery/prepare", map[string]any{
		"alias": alias, "entered_recovery_key_handle": beginData.EnteredKeyHandle,
		"challenge_token": "server-challenge", "signature": "server-signature",
		"wrapped_keeper_b64": wrappedOld, "recovery_key_version": recoverykey.Version,
		"server_key_version": 1, "new_recovery_key": newRK,
		"account_id": routeOwner, "rotated_at": time.Now().Unix(),
	})
	if code != http.StatusOK || !prepared.Success || strings.Contains(body, newRK) || strings.Contains(body, "PRIVATE KEY") {
		t.Fatalf("prepare: %d %s", code, body)
	}
	var prep proto.AuthRecoveryPrepareResponseData
	_ = json.Unmarshal(prepared.Data, &prep)
	after := store.Snapshot()
	for key, value := range before {
		if after[key] != value {
			t.Fatalf("prepare changed %s before the server accepted", key)
		}
	}

	groupDEK := bytes.Repeat([]byte{0x33}, 32)
	rewrap := map[string]any{
		"challenge_token": "server-challenge", "signature": "server-signature",
		"recovery_handle": prep.RecoveryHandle, "wrapping_alg": wrapLabel, "encrypted_group_dek": wrapTo(t, encryptionOf(old.PublicKey).PublicKey, groupDEK),
		"server_key_version": 1,
	}
	if code, result, body := callRoute(t, server, session, csrf, "/v1/auth/recovery/rewrap-group-dek", rewrap); code != http.StatusOK || result.Success {
		t.Fatalf("rewrap before acceptance: %d %s", code, body)
	}

	if code, result, body := callRoute(t, server, session, csrf, "/v1/auth/signup/save-session-code", map[string]any{
		"encrypted_session_code": wrapTo(t, prep.NewEncryptionPublicKey, []byte("new-session")),
		"signature":              "server-signature", "server_key_version": 1,
	}); code != http.StatusOK || !result.Success || strings.Contains(body, "new-session") {
		t.Fatalf("save session code: %d %s", code, body)
	}
	if active, _ := keychain.GetPublicKey(store); active != prep.NewPublicKey {
		t.Fatal("the accepted recovery key was not promoted")
	}

	code, result, body := callRoute(t, server, session, csrf, "/v1/auth/recovery/rewrap-group-dek", rewrap)
	if code != http.StatusOK || !result.Success {
		t.Fatalf("rewrap after acceptance: %d %s", code, body)
	}
	var rewrapped proto.DEKRewrapWithOldKeyResponseData
	_ = json.Unmarshal(result.Data, &rewrapped)
	activePrivate, _ := keychain.GetEncryptionPrivateKeyForUse(store)
	if !bytes.Equal(openWith(t, activePrivate, rewrapped.NewEncryptedGroupDEK), groupDEK) {
		t.Fatal("the rewrap is not to the promoted key")
	}

	withTarget := map[string]any{}
	for key, value := range rewrap {
		withTarget[key] = value
	}
	withTarget["new_public_key"] = routeKeypair(t).PublicKey
	if code, _, _ := callRoute(t, server, session, csrf, "/v1/auth/recovery/rewrap-group-dek", withTarget); code != http.StatusBadRequest {
		t.Fatalf("a caller-chosen rewrap target was accepted: %d", code)
	}

	if code, result, _ := callRoute(t, server, session, csrf, "/v1/auth/recovery/close",
		map[string]string{"recovery_handle": prep.RecoveryHandle}); code != http.StatusOK || !result.Success {
		t.Fatalf("close: %d", code)
	}
}

// A refused recovery through the routes, and an abort after the server
// refused, both leave the keyring byte-identical.
func TestAppRecoveryRoutesRefuseAndAbortWithoutAKeyringChange(t *testing.T) {
	server := newTestServer(t)
	server.app.ServerKeyVerifier = testdouble.AlwaysOKVerifier{}
	store := server.app.Store.(*testdouble.MemorySecretStore)
	owner := routeKeypair(t)
	if err := testdouble.SaveActiveAccountKeys(store, owner, routeOwner); err != nil {
		t.Fatal(err)
	}
	if err := keychain.SaveSessionCode(store, "before"); err != nil {
		t.Fatal(err)
	}
	session, csrf := openTestSession(t, server)
	const alias, rk = "alice", "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ"
	_, wrapKey, _ := recoverykey.Derive([]byte(rk), alias, recoverykey.Version)
	wrappedOld, _ := keepercrypto.AESGCMEncryptBase64(rand.Reader, wrapKey, bundleOf(t, owner))
	before := store.Snapshot()

	prepare := func(entered string) (routeResult, string) {
		_, begin, _ := callRoute(t, server, session, csrf, "/v1/auth/recovery/begin",
			map[string]string{"alias": alias, "recovery_key": entered})
		var beginData proto.AuthRecoveryBeginResponseData
		_ = json.Unmarshal(begin.Data, &beginData)
		_, result, body := callRoute(t, server, session, csrf, "/v1/auth/recovery/prepare", map[string]any{
			"alias": alias, "entered_recovery_key_handle": beginData.EnteredKeyHandle,
			"challenge_token": "c", "signature": "s", "wrapped_keeper_b64": wrappedOld,
			"recovery_key_version": recoverykey.Version, "new_recovery_key": "ZYXW-VUTS-RQPN-MLKJ-HGFE-DCBA",
			"account_id": routeOwner, "rotated_at": time.Now().Unix(),
		})
		return result, body
	}

	if result, body := prepare("BCDE-FGHJ-KLMN-PQRS-TUVW-XYZ2"); result.Success {
		t.Fatalf("a wrong RK24 prepared: %s", body)
	}
	if got := store.Snapshot(); !reflect.DeepEqual(got, before) {
		t.Fatal("a wrong RK24 changed the keyring")
	}

	result, _ := prepare(rk)
	if !result.Success {
		t.Fatal("prepare with the right RK24 failed")
	}
	var prep proto.AuthRecoveryPrepareResponseData
	_ = json.Unmarshal(result.Data, &prep)
	if code, aborted, body := callRoute(t, server, session, csrf, "/v1/auth/recovery/abort",
		map[string]string{"new_public_key": prep.NewPublicKey}); code != http.StatusOK || !aborted.Success {
		t.Fatalf("abort: %d %s", code, body)
	}
	if got := store.Snapshot(); !reflect.DeepEqual(got, before) {
		t.Fatal("abort did not restore the keyring")
	}
}

// The App reaches the group DEK wraps only in their pin-enforced form.
func TestAppGroupDEKRoutesAlwaysEnforcePins(t *testing.T) {
	server := newTestServer(t)
	store := server.app.Store.(*testdouble.MemorySecretStore)
	own := routeKeypair(t)
	_ = testdouble.SaveActiveAccountKeys(store, own, routeOwner)
	session, csrf := openTestSession(t, server)
	peer := routeKeypair(t)
	archive := routeKeypair(t)
	stranger := routeKeypair(t)
	groupDEK := bytes.Repeat([]byte{0x44}, 32)
	wrappedForMe := wrapTo(t, encryptionOf(own.PublicKey).PublicKey, groupDEK)

	// generate wraps to this Keeper's own key, whatever the caller wants.
	code, generated, body := callRoute(t, server, session, csrf, "/v1/group-dek/generate", map[string]any{})
	if code != http.StatusOK || !generated.Success {
		t.Fatalf("generate: %d %s", code, body)
	}
	var gen proto.GroupDEKGenerateAndOpenResponseData
	_ = json.Unmarshal(generated.Data, &gen)
	if len(openWith(t, encryptionOf(own.PublicKey).PrivateKey, gen.EncryptedForMeB64)) != 32 {
		t.Fatal("generated DEK is not wrapped to the own key")
	}
	if code, _, _ := callRoute(t, server, session, csrf, "/v1/group-dek/generate",
		map[string]string{"my_public_key": stranger.PublicKey}); code != http.StatusBadRequest {
		t.Fatalf("generate took a caller key: %d", code)
	}
	if code, closed, _ := callRoute(t, server, session, csrf, "/v1/group-dek/close",
		map[string]string{"group_handle": gen.GroupHandle}); code != http.StatusOK || !closed.Success {
		t.Fatalf("close: %d", code)
	}

	member := map[string]any{
		"wrapping_alg": wrapLabel, "wrapped_for_me_b64": wrappedForMe, "other_public_key": peer.PublicKey,
		"owner_account_id": routeOwner, "other_account_id": routePeer,
	}
	code, result, body := callRoute(t, server, session, csrf, "/v1/group-dek/rewrap-for-member", member)
	if code != http.StatusOK || result.Success || result.ErrorCode != "not_found" || strings.Contains(body, "encrypted_for_other") {
		t.Fatalf("unsigned member rewrap: %d %s", code, body)
	}
	for _, missing := range []string{"owner_account_id", "other_account_id"} {
		without := map[string]any{}
		for key, value := range member {
			if key != missing {
				without[key] = value
			}
		}
		if code, _, _ := callRoute(t, server, session, csrf, "/v1/group-dek/rewrap-for-member", without); code != http.StatusBadRequest {
			t.Fatalf("member rewrap without %s: %d", missing, code)
		}
	}

	// A changed key cannot bypass the missing online decision.
	changed := map[string]any{}
	for key, value := range member {
		changed[key] = value
	}
	changed["other_public_key"] = stranger.PublicKey
	code, result, body = callRoute(t, server, session, csrf, "/v1/group-dek/rewrap-for-member", changed)
	if code != http.StatusOK || result.Success || result.ErrorCode != "not_found" || strings.Contains(body, "encrypted_for_other") {
		t.Fatalf("changed key: %d %s", code, body)
	}

	many := func(recipients []map[string]any, extra map[string]any) (int, routeResult, string) {
		payload := map[string]any{
			"wrapping_alg": wrapLabel, "wrapped_for_me_b64": wrappedForMe, "owner_account_id": routeOwner, "recipients": recipients,
		}
		for key, value := range extra {
			payload[key] = value
		}
		return callRoute(t, server, session, csrf, "/v1/group-dek/rewrap-for-many", payload)
	}
	code, result, body = many([]map[string]any{
		{"public_key": own.PublicKey},
		{"account_id": routePeer, "public_key": peer.PublicKey},
		{"public_key": archive.PublicKey, "org_archive": true},
	}, nil)
	if code != http.StatusOK || result.Success || result.ErrorCode != "not_found" || strings.Contains(body, "encrypted_for_recipients") {
		t.Fatalf("unsigned many rewrap: %d %s", code, body)
	}
	refusals := map[string][]map[string]any{
		"an exempt stranger":         {{"public_key": stranger.PublicKey}},
		"two archive keys":           {{"public_key": archive.PublicKey, "org_archive": true}, {"public_key": stranger.PublicKey, "org_archive": true}},
		"an archive-flagged account": {{"account_id": routePeer, "public_key": peer.PublicKey, "org_archive": true}},
		"no recipients":              {},
	}
	for name, recipients := range refusals {
		if code, _, _ := many(recipients, nil); code != http.StatusBadRequest {
			t.Fatalf("many with %s: %d", name, code)
		}
	}
	if code, _, _ := many([]map[string]any{{"account_id": routePeer, "public_key": peer.PublicKey}},
		map[string]any{"recipient_public_keys": []string{stranger.PublicKey}}); code != http.StatusBadRequest {
		t.Fatalf("the unenforced recipient list was accepted: %d", code)
	}
}

// The wrap routes carry pin context (rotation chains, transparency proofs)
// far past the 8 KiB every other route keeps.
func TestAppGroupDEKRoutesTakeTheirOwnSizeCap(t *testing.T) {
	server := newTestServer(t)
	store := server.app.Store.(*testdouble.MemorySecretStore)
	own := routeKeypair(t)
	_ = testdouble.SaveActiveAccountKeys(store, own, routeOwner)
	session, csrf := openTestSession(t, server)
	recipients := []map[string]any{}
	for i := 0; i < 24; i++ {
		recipients = append(recipients, map[string]any{
			"account_id": "33333333-3333-4333-8333-" + strings.Repeat("0", 10) + string(rune('a'+i/10)) + string(rune('0'+i%10)),
			"public_key": routeKeypair(t).PublicKey,
		})
	}
	payload := map[string]any{
		"wrapping_alg": wrapLabel, "wrapped_for_me_b64": wrapTo(t, encryptionOf(own.PublicKey).PublicKey, bytes.Repeat([]byte{1}, 32)),
		"owner_account_id": routeOwner, "recipients": recipients,
	}
	raw, _ := json.Marshal(payload)
	if len(raw) <= maxRequestBytes {
		t.Fatalf("payload %d is not past the default cap", len(raw))
	}
	if code, result, body := callRoute(t, server, session, csrf, "/v1/group-dek/rewrap-for-many", payload); code != http.StatusOK || result.Success || result.ErrorCode != "not_found" {
		t.Fatalf("large unsigned rewrap was not decoded then refused: %d %s", code, body)
	}
	if code, _, _ := callRoute(t, server, session, csrf, "/v1/auth/recovery/begin", map[string]string{
		"alias": strings.Repeat("a", maxRequestBytes), "recovery_key": "x",
	}); code != http.StatusBadRequest {
		t.Fatalf("an oversized recovery request was accepted: %d", code)
	}
}

// Every App route that names an account hands the log proof of its encryption
// key to the action, and refuses one it would have to drop.
func TestAppRoutesForwardEncryptionKeyEvidence(t *testing.T) {
	server, _ := newChatTestServer(t)
	store := server.app.Store
	own := routeKeypair(t)
	if err := testdouble.SaveActiveAccountKeys(store, own, routeOwner); err != nil {
		t.Fatal(err)
	}
	if err := keychain.OrgArchiveStagingSlot(routeOwner).SavePublic(store, routeKeypair(t).PublicKey); err != nil {
		t.Fatal(err)
	}
	evidence := &proto.KeyTransparencyEvidence{StatementB64: "c3RhdGVtZW50", InclusionProofB64: []string{}, ConsistencyProofB64: []string{}}
	ctx := context.Background()

	bound, err := bindMemberRewrap(server, ctx, &appMemberRewrap{OwnerAccountID: routeOwner, OtherAccountID: routePeer, EncryptionKeyEvidence: evidence})
	if err != nil || bound.(proto.DEKRewrapForMemberRequest).EncryptionKeyEvidence != evidence {
		t.Fatalf("member rewrap: %+v, %v", bound, err)
	}
	bound, err = bindManyRewrap(server, ctx, &appManyRewrap{OwnerAccountID: routeOwner,
		Recipients: []appManyRecipient{{AccountID: routePeer, PublicKey: "peer", EncryptionKeyEvidence: evidence}}})
	if err != nil || bound.(proto.DEKUnwrapAndRewrapForManyRequest).Recipients[0].EncryptionKeyEvidence != evidence {
		t.Fatalf("many rewrap: %+v, %v", bound, err)
	}
	bound, err = bindQuorumCombine(server, ctx, &appQuorumCombine{OwnerAccountID: routeOwner,
		Recipients: []proto.DEKRewrapRecipient{{AccountID: routePeer, EncryptionKeyEvidence: evidence}}})
	if err != nil || bound.(proto.ArchiveQuorumCombineAndRewrapRequest).Recipients[0].EncryptionKeyEvidence != evidence {
		t.Fatalf("quorum combine: %+v, %v", bound, err)
	}
	bound, err = bindArchiveRewrap(server, ctx, &appArchiveRewrap{
		OwnerAccountID: routeOwner, RecipientAccountID: routePeer, RecipientPublicKey: "peer", EncryptionKeyEvidence: evidence,
	})
	if err != nil || bound.(proto.ArchiveUnwrapAndRewrapRequest).EncryptionKeyEvidence != evidence {
		t.Fatalf("archive rewrap: %+v, %v", bound, err)
	}

	// No account, or a key that is no account's: nothing for the proof to be
	// about. Each of these binds without it.
	for name, bind := range map[string]func(*proto.KeyTransparencyEvidence) error{
		"the org archive key": func(e *proto.KeyTransparencyEvidence) error {
			_, err := bindManyRewrap(server, ctx, &appManyRewrap{OwnerAccountID: routeOwner,
				Recipients: []appManyRecipient{{PublicKey: "archive", OrgArchive: true, EncryptionKeyEvidence: e}}})
			return err
		},
		"the own key": func(e *proto.KeyTransparencyEvidence) error {
			_, err := bindManyRewrap(server, ctx, &appManyRewrap{OwnerAccountID: routeOwner,
				Recipients: []appManyRecipient{{PublicKey: own.PublicKey, EncryptionKeyEvidence: e}}})
			return err
		},
		"a handoff": func(e *proto.KeyTransparencyEvidence) error {
			_, err := bindArchiveRewrap(server, ctx, &appArchiveRewrap{OrgID: routeOwner, OwnerAccountID: routeOwner,
				ArchiveRecipientAccountID: routePeer, AccountArchivePublicKey: "archive", EncryptionKeyEvidence: e})
			return err
		},
		"an archive rotation": func(e *proto.KeyTransparencyEvidence) error {
			_, err := bindArchiveRewrap(server, ctx, &appArchiveRewrap{OrgID: routeOwner, OwnerAccountID: routeOwner,
				ToStagedArchiveKey: true, EncryptionKeyEvidence: e})
			return err
		},
	} {
		if err := bind(nil); err != nil {
			t.Errorf("%s without evidence: %v", name, err)
		}
		if err := bind(evidence); !errors.Is(err, errAppRouteRefused) {
			t.Errorf("%s with evidence: %v, want refused", name, err)
		}
	}
}

// The App's first pin of a peer under Key Transparency carries the peer's
// enrollment proof; the pin-enforced App wraps must hand it to the handler
// instead of refusing the body.
func TestAppGroupDEKRoutesForwardEnrollmentEvidence(t *testing.T) {
	evidence := &proto.KeyTransparencyEvidence{
		StatementB64: "c3RhdGVtZW50", SaltB64: "c2FsdA==", CheckpointB64: "Y2hlY2twb2ludA==",
		LeafIndex: 3, InclusionProofB64: []string{}, PreviousTreeSize: 2, ConsistencyProofB64: []string{},
	}
	bound, err := bindMemberRewrap(nil, context.Background(), &appMemberRewrap{
		WrappedForMeB64: "d3JhcHBlZA==", OtherPublicKey: "peer", OwnerAccountID: routeOwner,
		OtherAccountID: routePeer, EnrollmentEvidence: evidence,
		OtherEncryptionPublicKey: "encryption", OtherEncryptionKeySignature: "signature",
	})
	if err != nil {
		t.Fatalf("bind member rewrap: %v", err)
	}
	if got := bound.(proto.DEKRewrapForMemberRequest); got.OtherEncryptionPublicKey != "encryption" || got.OtherEncryptionKeySignature != "signature" {
		t.Fatalf("member rewrap dropped the encryption key or its signature: %+v", got)
	}
	if got := bound.(proto.DEKRewrapForMemberRequest).EnrollmentEvidence; got != evidence {
		t.Fatalf("member rewrap evidence = %v, want the App's", got)
	}
	bound, err = bindManyRewrap(nil, context.Background(), &appManyRewrap{
		WrappedForMeB64: "d3JhcHBlZA==", SourceHandle: "generated-handle", OwnerAccountID: routeOwner,
		Recipients: []appManyRecipient{{AccountID: routePeer, PublicKey: "peer", EnrollmentEvidence: evidence,
			EncryptionPublicKey: "encryption", EncryptionKeySignature: "signature"}},
	})
	if err != nil {
		t.Fatalf("bind many rewrap: %v", err)
	}
	if got := bound.(proto.DEKUnwrapAndRewrapForManyRequest).Recipients[0].EnrollmentEvidence; got != evidence {
		t.Fatalf("many rewrap evidence = %v, want the App's", got)
	}
	if got := bound.(proto.DEKUnwrapAndRewrapForManyRequest).Recipients[0]; got.EncryptionPublicKey != "encryption" || got.EncryptionKeySignature != "signature" {
		t.Fatalf("many rewrap dropped the encryption key or its signature: %+v", got)
	}
	if got := bound.(proto.DEKUnwrapAndRewrapForManyRequest).SourceHandle; got != "generated-handle" {
		t.Fatal("App route dropped the generated Group DEK source handle")
	}
	// Only an account recipient is pinned; the org archive key takes no proof.
	if _, err := bindManyRewrap(nil, context.Background(), &appManyRewrap{
		WrappedForMeB64: "d3JhcHBlZA==", OwnerAccountID: routeOwner,
		Recipients: []appManyRecipient{{PublicKey: "archive", OrgArchive: true, EnrollmentEvidence: evidence}},
	}); !errors.Is(err, errAppRouteRefused) {
		t.Fatalf("archive recipient with evidence: %v, want refused", err)
	}

	// Through the route: the body with the proof decodes (no Key
	// Transparency trust here, so the wrap itself goes ahead).
	server := newTestServer(t)
	store := server.app.Store.(*testdouble.MemorySecretStore)
	own := routeKeypair(t)
	_ = testdouble.SaveActiveAccountKeys(store, own, routeOwner)
	session, csrf := openTestSession(t, server)
	peer := routeKeypair(t)
	code, result, body := callRoute(t, server, session, csrf, "/v1/group-dek/rewrap-for-member", map[string]any{
		"wrapping_alg": wrapLabel, "wrapped_for_me_b64": wrapTo(t, encryptionOf(own.PublicKey).PublicKey, bytes.Repeat([]byte{0x44}, 32)),
		"other_public_key": peer.PublicKey, "owner_account_id": routeOwner, "other_account_id": routePeer,
		"enrollment_evidence": evidence,
	})
	if code != http.StatusOK || result.Success || result.ErrorCode != "not_found" || strings.Contains(body, "encrypted_for_other") {
		t.Fatalf("unsigned member rewrap with enrollment evidence: %d %s", code, body)
	}
}
