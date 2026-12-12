package keystore

import "testing"

// lv143: forgetting a pin lets the next observation take a changed key as a
// first use, and neither the Extension nor the App calls it. Every build,
// keeper_e2e included, refuses it to a Native Messaging frame before the
// handler runs, so no pin is read or deleted.
func TestPeerKeyPinForgetIsRefusedToNativeMessaging(t *testing.T) {
	app, _, store := newLeaseApp(t)
	before := store.calls.Load()
	frame := `{"action":"peer_key_pin_forget","request_id":"x","payload":{"owner_account_id":"a1111111-1111-4111-8111-111111111111","account_id":"b2222222-2222-4222-8222-222222222222"}}`
	response := app.HandleRequest([]byte(frame))
	if response.Success || response.ErrorCode != ErrCodeChatAppCallerRequired || response.RequestID != "x" {
		t.Fatalf("peer_key_pin_forget over Native Messaging: %+v", response)
	}
	if store.calls.Load() != before {
		t.Fatal("the refused request read the keychain")
	}
}

// The Extension options page resets the pin owner over Native Messaging, so
// peer_key_owner_reset stays reachable there.
func TestPeerKeyOwnerResetStillAnswersNativeMessaging(t *testing.T) {
	app, _, _ := newLeaseApp(t)
	response := app.HandleRequest([]byte(`{"action":"peer_key_owner_reset","request_id":"x","payload":{}}`))
	if response.ErrorCode == ErrCodeChatAppCallerRequired {
		t.Fatalf("peer_key_owner_reset over Native Messaging was refused: %+v", response)
	}
}
