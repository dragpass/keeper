package localrpc

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/recoverykey"
)

// reissueToken is a request as the server writes it. wrapped is the stored
// bundle; encryptedDEK is set for the password basis only.
func reissueToken(t *testing.T, challenge, publicKeyPEM, accountID, wrapped, encryptedDEK string, now time.Time) string {
	t.Helper()
	fingerprint := crypto.AccountKeyFingerprint([]byte(publicKeyPEM))
	basis, bundleKey, version, passwordWrap := "recovery_key", fingerprint, "1", "-"
	if encryptedDEK != "" {
		hash, err := proto.PasswordWrapHash(encryptedDEK)
		if err != nil {
			t.Fatal(err)
		}
		basis, bundleKey, version, passwordWrap = "password", "-", "-", hash
	}
	return "dragpass.recoverykeyreissuerequest|1|" + strings.Join([]string{
		challenge, basis, accountID, fingerprint, bundleKey, proto.RecoveryWrappedKeeperHash(wrapped), version, passwordWrap,
		strconv.FormatInt(now.Unix(), 10), strconv.FormatInt(now.Unix()+900, 10),
	}, "|")
}

// reissueBody is the App's request with the current recovery key. Its
// signature passes only a verifier that takes every one.
func reissueBody(t *testing.T, publicKeyPEM, accountID, wrapped, currentKey, newKey string, now time.Time) map[string]string {
	t.Helper()
	return map[string]string{
		"challenge_token": reissueToken(t, operatorTestChallenge, publicKeyPEM, accountID, wrapped, "", now), "signature": "sig",
		"current_recovery_key": currentKey, "wrapped_keeper_b64": wrapped, "new_recovery_key": newKey,
	}
}

func wrappedBundleOf(t *testing.T, signing *crypto.KeyPair, recoveryKey, alias string) string {
	t.Helper()
	wrapKey, err := recoverykey.DeriveWrapKey([]byte(recoveryKey), alias, recoverykey.Version)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := crypto.AESGCMEncryptBase64(rand.Reader, wrapKey, bundleOf(t, signing))
	if err != nil {
		t.Fatal(err)
	}
	return wrapped
}

// The App has no other way to read what this build does outside chat.
func TestAppReadsTheOperatorAndRecoveryCapabilities(t *testing.T) {
	server := newTestServer(t)
	session, csrf := openTestSession(t, server)
	code, result, body := callRoute(t, server, session, csrf, "/v1/chat/capability", map[string]any{})
	if code != http.StatusOK || !result.Success {
		t.Fatalf("capability: %d %s", code, body)
	}
	var data struct {
		Operator []string `json:"operator_capabilities"`
		Recovery []string `json:"recovery_capabilities"`
	}
	if err := json.Unmarshal(result.Data, &data); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(data.Operator, []string{"recovery_proof_v1"}) || !slices.Equal(data.Recovery, []string{"reissue_proof_v1"}) {
		t.Fatalf("capabilities: %s", result.Data)
	}
}

// No App route takes the password or an answer to the confirmation.
func TestReissueConfirmationRoutesDecodeStrictly(t *testing.T) {
	server := newTestServer(t)
	session, csrf := openTestSession(t, server)
	for path, body := range map[string]map[string]any{
		"/v1/auth/recovery-key/confirmation/open":   {"challenge_token": "x", "signature": "sig", "encrypted_dek_b64": "x", "password": "x"},
		"/v1/auth/recovery-key/confirmation/result": {"challenge_id": operatorTestChallenge, "confirmed": true},
		"/v1/auth/recovery-key/reissue-prepare":     {"challenge_token": "x", "signature": "sig", "new_recovery_key": "x", "password": "x"},
	} {
		if code, _, answer := callRoute(t, server, session, csrf, path, body); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", path, code, answer)
		}
	}
}

func TestAccountCommandMessagesAreStrictAndReachOnlyTheirOwnOperations(t *testing.T) {
	f := newOperatorFixture(t)
	for _, message := range []string{
		`{"op":"recovery_key_reissue_read","recovery_key":"x"}`, `{"op":"recovery_key_reissue_read"}{}`,
		`{"op":"recovery_key_reissue_confirm","password":"x"}`, `{"op":"read","password_b64":"eA=="}`,
	} {
		response := f.server.app.HandleOperatorCommand(context.Background(), []byte(message))
		if response.Success || response.ErrorCode != "validation_error" {
			t.Errorf("%s: %+v", message, response)
		}
	}
	command, err := DialOperatorCommand(f.address, f.secret)
	if err != nil {
		t.Fatal(err)
	}
	// An open operator request is not one of a re-issue.
	f.openRequest(t, f.app(t))
	var refusal *OperatorCommandError
	if _, err := command.ReadReissue(); !errors.As(err, &refusal) || refusal.Code != "not_found" {
		t.Fatalf("read: %v", err)
	}
	if _, err := command.ConfirmReissue(operatorTestChallenge, []byte("x")); !errors.As(err, &refusal) || refusal.Code != "not_found" {
		t.Fatalf("confirm: %v", err)
	}
	if err := command.CancelReissue(operatorTestChallenge); !errors.As(err, &refusal) || refusal.Code != "not_found" {
		t.Fatalf("cancel: %v", err)
	}
	if _, err := command.Read(); err != nil {
		t.Fatalf("the operator request is gone: %v", err)
	}
}

func TestReissueConfirmMessageIsTheRequestsJSON(t *testing.T) {
	for _, password := range []string{"", "a", `quote " and \ and 가나다`} {
		got, err := reissueConfirmMessage(operatorTestChallenge, []byte(password))
		if err != nil {
			t.Fatal(err)
		}
		var request proto.AccountCommandRequest
		if err := json.Unmarshal(got, &request); err != nil {
			t.Fatalf("%q: %v", password, err)
		}
		if request.Op != proto.AccountCommandReissueConfirm || request.ChallengeID != operatorTestChallenge || string(request.Password) != password {
			t.Fatalf("%q: %+v", password, request)
		}
	}
}
