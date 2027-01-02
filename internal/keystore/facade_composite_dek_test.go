// facade_composite_dek_test.go: dispatch coupling tests for composite DEK
// actions + personal DEK suite. Handler-unit coverage lives in
// dek_actions_test.go / group_dek_composite_actions_test.go — here we
// look at the JSON envelope + dispatch coupling.
package keystore

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/crypto"

	"golang.org/x/crypto/pbkdf2"

	"github.com/dragpass/keeper/internal/keystore/handlers"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// TestHandleAppRequest_GroupDEKGenerateAndOpen_JSONDispatch verifies that
// the composite action is invoked via the dispatcher and the response
// includes group_handle + encrypted_for_me_b64.
func TestHandleAppRequest_GroupDEKGenerateAndOpen_JSONDispatch(t *testing.T) {
	app := newFacadeTestApp()
	pubPEM, _ := setupAppKeyPair(t, app)
	pubJSON, _ := json.Marshal(pubPEM)
	msg := fmt.Sprintf(`{"action":"group_dek_generate_and_open","request_id":"r-gen","payload":{"my_public_key":%s}}`, pubJSON)
	resp := app.HandleAppRequest(context.Background(), "facade-session", "", []byte(msg))
	if !resp.Success {
		t.Fatalf("dispatch failed: %s", resp.Error)
	}
	if resp.RequestID != "r-gen" {
		t.Errorf("request_id echo: got %q", resp.RequestID)
	}
	rawJSON, _ := json.Marshal(resp.Data)
	var data GroupDEKGenerateAndOpenResponseData
	json.Unmarshal(rawJSON, &data)
	if data.GroupHandle == "" {
		t.Error("group_handle should not be empty")
	}
	if data.EncryptedForMeB64 == "" {
		t.Error("encrypted_for_me_b64 should not be empty")
	}
	t.Cleanup(func() {
		app.GroupSessions.Close(data.GroupHandle)
	})
}

// An App request without a server decision cannot reach the rewrap handler.
func TestHandleAppRequest_DEKRewrapForMember_JSONDispatch(t *testing.T) {
	app := newFacadeTestApp()
	myPubPEM, _ := setupAppKeyPair(t, app)
	otherKP, _ := GenerateRSAKeyPair()

	// Seed raw + wrap with my public key
	dek := make([]byte, 32)
	for i := range dek {
		dek[i] = byte(0x10 + i)
	}
	myPub, _ := ParsePublicKey(testdouble.EncryptionPairOf(myPubPEM).PublicKey)
	wrappedForMe, _ := EncryptData(myPub, dek)
	wrappedB64 := base64.StdEncoding.EncodeToString(wrappedForMe)

	wrappedJSON, _ := json.Marshal(wrappedB64)
	pubJSON, _ := json.Marshal(otherKP.PublicKey)
	msg := fmt.Sprintf(
		`{"action":"dek_rewrap_for_member","request_id":"r-rewrap","payload":{"wrapping_alg":"rsa-oaep-sha256-2048","wrapped_for_me_b64":%s,"other_public_key":%s,`+
			`"owner_account_id":"11111111-1111-4111-8111-111111111111","other_account_id":"33333333-3333-4333-8333-333333333333"}}`,
		wrappedJSON, pubJSON,
	)
	resp := app.HandleAppRequest(context.Background(), "facade-session", "", []byte(msg))
	if resp.Success || resp.ErrorCode != "not_found" || resp.Data != nil {
		t.Fatalf("unsigned dispatch was not refused: success=%t code=%s", resp.Success, resp.ErrorCode)
	}
	if resp.RequestID != "r-rewrap" {
		t.Errorf("request_id echo: got %q", resp.RequestID)
	}
}

// signupWraps builds the two wraps signup produces for one new DEK: the
// password wrap the server keeps and the device wrap this device keeps. The
// dispatch tests below need them as input, and the action that used to hand
// them out (dek_generate_and_wrap_dual) is gone.
func signupWraps(t *testing.T, password string, deviceKey []byte) DEKGenerateAndWrapDualResponseData {
	t.Helper()
	dek := bytes.Repeat([]byte{0x5a}, 32)
	salt := bytes.Repeat([]byte{0x11}, handlers.DekSaltLength)
	kek := pbkdf2.Key([]byte(password), salt, handlers.DekPBKDF2Iterations, handlers.DekKEKLength, sha256.New)
	iv, ct, err := crypto.SealAESGCM(rand.Reader, kek, dek, nil)
	if err != nil {
		t.Fatalf("password wrap: %v", err)
	}
	deviceWrapped, err := crypto.AESGCMEncryptBase64(rand.Reader, deviceKey, dek)
	if err != nil {
		t.Fatalf("device wrap: %v", err)
	}
	passwordWrapped := append(append(append([]byte{}, salt...), iv...), ct...)
	return DEKGenerateAndWrapDualResponseData{
		PasswordWrappedDEKB64: base64.StdEncoding.EncodeToString(passwordWrapped),
		DeviceWrappedDEKB64:   deviceWrapped,
	}
}

// TestHandleRequest_DEKUnwrapEncrypt_FullFlow verifies the full flow
// signup → unwrap_and_encrypt → unwrap_and_decrypt through the dispatch
// layer.
func TestHandleRequest_DEKUnwrapEncrypt_FullFlow(t *testing.T) {
	app := newFacadeTestApp()
	if err := keychain.SaveDeviceKey(app.Store, base64.StdEncoding.EncodeToString(make([]byte, 32))); err != nil {
		t.Fatalf("saveDeviceKey: %v", err)
	}
	if _, _, err := keychain.SetAccountBinding(app.Store, "6f1c2a8e-3b4d-4c5e-9f60-718293a4b5c6", "alice", true); err != nil {
		t.Fatalf("account binding: %v", err)
	}

	signupData := signupWraps(t, "p", make([]byte, 32))

	plaintextB64 := base64.StdEncoding.EncodeToString([]byte("hello"))

	// The AAD-free personal actions are refused through dispatch as well.
	legacy := app.HandleRequest([]byte(fmt.Sprintf(
		`{"action":"dek_unwrap_and_encrypt","request_id":"r-legacy","payload":{"encrypted_dek_b64":%q,"plaintext_b64":%q}}`,
		signupData.DeviceWrappedDEKB64, plaintextB64,
	)))
	if legacy.Success || legacy.ErrorCode != "TOKEN_LEGACY_REFUSED" {
		t.Fatalf("legacy encrypt: success=%t code=%q", legacy.Success, legacy.ErrorCode)
	}

	encMsg := fmt.Sprintf(
		`{"action":"dek_unwrap_and_encrypt_bound","request_id":"r-enc","payload":{"encrypted_dek_b64":%q,"token_expiry":"never","plaintext_b64":%q}}`,
		signupData.DeviceWrappedDEKB64, plaintextB64,
	)
	encResp := app.HandleRequest([]byte(encMsg))
	if !encResp.Success {
		t.Fatalf("encrypt: %s", encResp.Error)
	}
	if encResp.RequestID != "r-enc" {
		t.Errorf("request_id echo: got %q", encResp.RequestID)
	}
	encRaw, _ := json.Marshal(encResp.Data)
	var encData DEKUnwrapAndEncryptResponseData
	json.Unmarshal(encRaw, &encData)

	decMsg := fmt.Sprintf(
		`{"action":"dek_unwrap_and_decrypt_bound_to_clipboard","payload":{"encrypted_dek_b64":%q,"token_expiry":"never","dek_version":1,"iv_b64":%q,"ciphertext_b64":%q,"clipboard_ttl_ms":30000}}`,
		signupData.DeviceWrappedDEKB64, encData.IVB64, encData.CiphertextB64,
	)
	decResp := app.HandleRequest([]byte(decMsg))
	if !decResp.Success {
		t.Fatalf("decrypt-to-clipboard: %s", decResp.Error)
	}
	decRaw, _ := json.Marshal(decResp.Data)
	var decData ClipboardCopyResponseData
	json.Unmarshal(decRaw, &decData)
	if !decData.Copied || decData.ClipboardTTLMs != 30000 {
		t.Errorf("expected {copied:true, ttl:30000}, got %+v", decData)
	}

	legacyDec := app.HandleRequest([]byte(fmt.Sprintf(
		`{"action":"dek_unwrap_and_decrypt_to_clipboard","payload":{"encrypted_dek_b64":%q,"iv_b64":%q,"ciphertext_b64":%q,"clipboard_ttl_ms":30000}}`,
		signupData.DeviceWrappedDEKB64, encData.IVB64, encData.CiphertextB64,
	)))
	if legacyDec.Success || legacyDec.ErrorCode != "TOKEN_LEGACY_REFUSED" {
		t.Fatalf("legacy decrypt: success=%t code=%q", legacyDec.Success, legacyDec.ErrorCode)
	}
}

// TestHandleRequest_DEKRotateToDeviceKey_FullFlow verifies the
// signup → rotate full flow through the dispatch layer.
//
// Replace the keychain deviceKey with a new value right before rotate.
func TestHandleRequest_DEKRotateToDeviceKey_FullFlow(t *testing.T) {
	app := newFacadeTestApp()
	if err := keychain.SaveDeviceKey(app.Store, base64.StdEncoding.EncodeToString(make([]byte, 32))); err != nil {
		t.Fatalf("saveDeviceKey (1): %v", err)
	}

	signupData := signupWraps(t, "login-pw", make([]byte, 32))

	// Replace the keychain deviceKey with a new value (simulates a different device).
	deviceKey2 := make([]byte, 32)
	for i := range deviceKey2 {
		deviceKey2[i] = byte(0xAA)
	}
	if err := keychain.SaveDeviceKey(app.Store, base64.StdEncoding.EncodeToString(deviceKey2)); err != nil {
		t.Fatalf("saveDeviceKey (2): %v", err)
	}

	rotateMsg := fmt.Sprintf(
		`{"action":"dek_rotate_to_device_key","request_id":"r-rotate","payload":{"password":"login-pw","encrypted_dek_b64":%q}}`,
		signupData.PasswordWrappedDEKB64,
	)
	// dek_rotate_to_device_key is App-only (the App's sign-in restore route).
	rotateResp := app.HandleAppRequest(context.Background(), "session", "", []byte(rotateMsg))
	if !rotateResp.Success {
		t.Fatalf("rotate: %s", rotateResp.Error)
	}
	if rotateResp.RequestID != "r-rotate" {
		t.Errorf("request_id echo: got %q", rotateResp.RequestID)
	}
	rotateRaw, _ := json.Marshal(rotateResp.Data)
	var rotateData DEKRotateToDeviceKeyResponseData
	json.Unmarshal(rotateRaw, &rotateData)
	if rotateData.DeviceWrappedDEKB64 == "" {
		t.Error("device_wrapped_dek_b64 should be populated")
	}
}

// Even the App cannot point an account-less rewrap at a key that is not this
// Keeper's own (protocol.md "Group DEK rewrap targets"); the handler checks it
// behind the App-only gate as defense in depth.
func TestHandleAppRequest_DEKRewrapForMember_NoAccountForeignKeyRefused(t *testing.T) {
	app := newFacadeTestApp()
	myPubPEM, _ := setupAppKeyPair(t, app)
	otherKP, _ := GenerateRSAKeyPair()

	dek := make([]byte, 32)
	myPub, _ := ParsePublicKey(testdouble.EncryptionPairOf(myPubPEM).PublicKey)
	wrappedForMe, _ := EncryptData(myPub, dek)
	wrappedJSON, _ := json.Marshal(base64.StdEncoding.EncodeToString(wrappedForMe))
	pubJSON, _ := json.Marshal(otherKP.PublicKey)
	msg := fmt.Sprintf(
		`{"action":"dek_rewrap_for_member","request_id":"r-foreign","payload":{"wrapping_alg":"rsa-oaep-sha256-2048","wrapped_for_me_b64":%s,"other_public_key":%s}}`,
		wrappedJSON, pubJSON,
	)
	resp := app.HandleAppRequest(context.Background(), "facade-session", "", []byte(msg))
	if resp.Success || resp.Data != nil {
		t.Fatalf("an account-less rewrap to a foreign key was not refused: %+v", resp)
	}
}
