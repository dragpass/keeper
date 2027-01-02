package handlers

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

const handoverTestNewDevice = "77777777-4444-4444-8444-444444444444"

// handoverSignRequest is a handover request naming oldFP as the leaf that
// signs, for a declaration of another device the account key signed. It is
// decoded from JSON the way the dispatcher decodes it.
func handoverSignRequest(t *testing.T, accountKey *crypto.KeyPair, oldFP string) proto.MLSLeafHandoverSignRequest {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := crypto.MLSLeafSignatureKeyFingerprint(public)
	now := time.Now().Unix()
	decl := proto.MLSLeafDeclaration{
		AccountID: leafTestAccountID, DeviceID: handoverTestNewDevice,
		SignatureKey: base64.StdEncoding.EncodeToString(public), SignatureKeyAlg: "ed25519", SignatureKeyFingerprint: fp,
		NotBefore: now, NotAfter: now + 86400, Reason: proto.MLSLeafReasonRotate,
	}
	priv, err := cryptotest.ParsePrivateKey(accountKey.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := crypto.SignData(cryptotest.Private(priv), decl.Canonical())
	if err != nil {
		t.Fatal(err)
	}
	decl.Signature = base64.StdEncoding.EncodeToString(sig)
	raw, _ := json.Marshal(map[string]any{
		"account_id": leafTestAccountID, "new_declaration": decl, "expires_at": now + 300,
		"old_signature_key_fingerprint": oldFP,
	})
	var req proto.MLSLeafHandoverSignRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatal(err)
	}
	return req
}

func seedHandoverActiveLeaf(t *testing.T, store keychain.SecretStore) string {
	t.Helper()
	public, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := keychain.SaveMLSLeafKey(store, keychain.MLSLeafKey{
		AccountID: leafTestAccountID, DeviceID: leafTestDeviceID, SecretKey: secret, PublicKey: public,
		Declaration: []byte("declaration"),
	}); err != nil {
		t.Fatal(err)
	}
	fp, _ := crypto.MLSLeafSignatureKeyFingerprint(public)
	return fp
}

// lv78 old leaf binding: the handover is signed only by the leaf the request
// names, checked under the leaf lock where the signing key is read. A leaf
// that changed since the request was prepared signs nothing.
func TestHandleMLSLeafHandoverSign_SignsOnlyWithTheNamedActiveLeaf(t *testing.T) {
	deps, _, store := newTestDeps(t)
	_, accountKey := seedActiveKeypairForRotateTest(t, store)
	named := seedHandoverActiveLeaf(t, store)

	resp := HandleMLSLeafHandoverSign(deps, handoverSignRequest(t, accountKey, named))
	data, ok := resp.Data.(proto.MLSLeafHandoverSignResponseData)
	if !resp.Success || !ok || data.Handover.OldSignatureKeyFP != named {
		t.Fatalf("a handover by the named leaf: %+v", resp)
	}

	seedHandoverActiveLeaf(t, store)
	resp = HandleMLSLeafHandoverSign(deps, handoverSignRequest(t, accountKey, named))
	if resp.Success || resp.ErrorCode != string(errs.ErrCodeChatMLSHandoverInvalid) {
		t.Fatalf("a handover naming a leaf that is no longer active: %+v", resp)
	}
}

// lv97 (user, 2026-12-07): the request keeps its 600 s window, which bounds
// when this device approves, while the handover it signs is valid for 7 days
// after issued_at, so a replacement admitted while a peer was offline still
// verifies. The signed expires_at is the one the server stores and compares
// at admission and every receiving Keeper compares.
func TestHandleMLSLeafHandoverSign_SignsASevenDayHandoverInsideTheRequestWindow(t *testing.T) {
	deps, _, store := newTestDeps(t)
	_, accountKey := seedActiveKeypairForRotateTest(t, store)
	named := seedHandoverActiveLeaf(t, store)
	req := handoverSignRequest(t, accountKey, named)

	resp := HandleMLSLeafHandoverSign(deps, req)
	data, ok := resp.Data.(proto.MLSLeafHandoverSignResponseData)
	if !resp.Success || !ok {
		t.Fatalf("handover sign: %+v", resp)
	}
	h := data.Handover
	if h.IssuedAt != deps.Now().Unix() && h.IssuedAt != deps.Now().Unix()-1 {
		t.Fatalf("issued_at = %d, want now", h.IssuedAt)
	}
	if h.ExpiresAt != h.IssuedAt+7*24*60*60 {
		t.Fatalf("expires_at = issued_at + %d, want issued_at + 7 days (request expiry %d)", h.ExpiresAt-h.IssuedAt, req.ExpiresAt)
	}
	if err := h.Validate("handover"); err != nil {
		t.Fatalf("the signed handover is not valid on the wire: %v", err)
	}

	// The request window still bounds the approval itself.
	for name, expiresAt := range map[string]int64{
		"request expired":        deps.Now().Unix(),
		"request beyond 600+60s": deps.Now().Unix() + 600 + 60 + 1,
	} {
		late := req
		late.ExpiresAt = expiresAt
		if resp := HandleMLSLeafHandoverSign(deps, late); resp.Success || resp.ErrorCode != string(errs.ErrCodeChatMLSHandoverInvalid) {
			t.Fatalf("%s: %+v", name, resp)
		}
	}
}

// A declaration without the label, or with another one, is not a declaration
// this device can approve, whoever signed it.
func TestHandleMLSLeafHandoverSign_RefusesAnUnlabelledDeclaration(t *testing.T) {
	deps, _, store := newTestDeps(t)
	_, accountKey := seedActiveKeypairForRotateTest(t, store)
	named := seedHandoverActiveLeaf(t, store)
	priv, err := cryptotest.ParsePrivateKey(accountKey.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"", "x", "rsa-pss-sha256"} {
		req := handoverSignRequest(t, accountKey, named)
		decl := &req.NewDeclaration
		decl.SignatureKeyAlg = label
		signed := decl.Canonical()
		if label == "" {
			// The text an earlier Keeper signed.
			signed = versionTwoLeafCanonical(*decl)
		}
		sig, err := crypto.SignData(cryptotest.Private(priv), signed)
		if err != nil {
			t.Fatal(err)
		}
		decl.Signature = base64.StdEncoding.EncodeToString(sig)
		if resp := HandleMLSLeafHandoverSign(deps, req); resp.Success || resp.Data != nil || resp.ErrorCode != string(errs.ErrCodeValidation) {
			t.Errorf("label %q: %+v", label, resp)
		}
	}
	// Labelled, but the account key signed the text without the label.
	relabelled := handoverSignRequest(t, accountKey, named)
	sig, err := crypto.SignData(cryptotest.Private(priv), versionTwoLeafCanonical(relabelled.NewDeclaration))
	if err != nil {
		t.Fatal(err)
	}
	relabelled.NewDeclaration.Signature = base64.StdEncoding.EncodeToString(sig)
	if resp := HandleMLSLeafHandoverSign(deps, relabelled); resp.Success || resp.Data != nil || resp.ErrorCode != string(errs.ErrCodeChatMLSHandoverInvalid) {
		t.Fatalf("a label the signature does not cover: %+v", resp)
	}
	if resp := HandleMLSLeafHandoverSign(deps, handoverSignRequest(t, accountKey, named)); !resp.Success {
		t.Fatalf("a labelled declaration: %+v", resp)
	}
}
