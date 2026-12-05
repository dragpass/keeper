//go:build keeper_e2e && !keeper_killseam

package keystore

import (
	"encoding/json"
	"testing"
)

// A keeper_e2e build exempts no account-level action over Native Messaging:
// org_member_removal_sign is refused there too (lv78 decision 2026-12-05).
func TestE2EBuildExemptsNoAccountActionOverNative(t *testing.T) {
	app, _, _ := newLeaseApp(t)
	for _, action := range []string{"org_member_removal_sign", "mls_device_revoke_sign", "mls_leaf_declare", "mls_leaf_handover_sign"} {
		frame, _ := json.Marshal(map[string]any{"action": action, "request_id": "r-1", "payload": map[string]any{
			"org_id": "b2222222-2222-4222-8222-222222222222", "removed_account_id": "a9999999-1111-4111-8111-111111111111",
			"admin_account_id": "a1111111-1111-4111-8111-111111111111",
		}})
		if response := app.HandleRequest(frame); response.Success ||
			(response.ErrorCode != ErrCodeChatOnlineDecisionRequired && response.ErrorCode != ErrCodeChatAppCallerRequired) {
			t.Fatalf("%s over Native in an E2E build: %+v", action, response)
		}
	}
}
