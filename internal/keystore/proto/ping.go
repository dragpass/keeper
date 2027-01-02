// ping_models.go — Ping response payload.

package proto

// ChatContract names the chat request and response contract this build
// speaks, so the extension can tell two builds apart that report the same
// version string. 5 is the wave 5 contract: room roles in the group context,
// signed removal / leave / revoke statements and leaf handovers carried in the
// Commit, the takeover and recovery rules. The MLS actions decode requests
// leniently (unknown fields are dropped), so a build without it would silently
// ignore the fields that contract adds; the extension refuses chat with a
// build that does not report at least the value it needs.
const ChatContract = 5

// ChatCapabilities names what this build's chat actions do, so a caller can
// require exactly what it depends on instead of reading anything into a number.
// Like chat_contract it is a compatibility signal and proves nothing: every
// request is still validated, and every signature still verified, on its own.
var ChatCapabilities = []string{
	"handover_admission.v1", // handover validity checked at signed Commit admission time
	"app_session_fence.v1",  // login intent binding and ordered chat claims
	"permit.v5",             // chat state permit canonical 5 (pending_device_revocations)
	"roles.v1",              // room roles in the group context (0xF0D1)
	"statements.v1",         // signed org removal / leave / device revoke, 30-day window
	"handover.v1",           // leaf handover approval for a device takeover
	"recovery.v1",           // a recovered identity is seated only by owner / admin / DM peer
	"sync_block.v1",         // a refused received Commit blocks the row, not the conversation
	"safety_number.v1",      // pairwise safety number on peer_key_pin_verify
	"removed_accounts.v1",   // mls_process reports the accounts a confirmed Commit removed
	"app_runtime.v1",        // chat runtime lease and the App's /v1/chat/* local routes
	"online_decision.v1",    // protected MLS actions run only through /v1/chat/online/{prepare,execute}
	// account-level MLS actions run only through /v1/chat/account-online/{prepare,execute}
	"account_online_decision.v1",
}

// GroupCapabilities names what this build's Group DEK actions do. Like
// chat_capabilities it is a compatibility signal, not proof: the Extension
// reads it to tell a member to update Keeper before it tries an audit-only
// grant, and an older Keeper that tried anyway would fail the OAEP label.
var GroupCapabilities = []string{
	"audit_only_v1",   // grant_context labels, the three audit actions, table receipts and decrypt permits
	"decrypt_only_v1", // decrypt-only grant labels, handles that seal nothing, narrow_to_decrypt_only
}

// OperatorCapabilities names what this build does in operator ceremonies, a
// compatibility signal like the lists above: the App asks for an update when
// it is missing, and only in the block that needs it.
var OperatorCapabilities = []string{
	"recovery_proof_v1", // the five steps of the operator recovery proof and its command
}

// RecoveryCapabilities names what this build does with an account's recovery
// key, a compatibility signal like the lists above.
var RecoveryCapabilities = []string{
	"reissue_proof_v1", // a re-issue needs the current RK24 or a confirmation with the password
}

type PingResponseData struct {
	Version              string   `json:"version"`
	Hash                 string   `json:"hash"`
	Path                 string   `json:"path"`
	ChatContract         int      `json:"chat_contract"`
	ChatCapabilities     []string `json:"chat_capabilities"`
	GroupCapabilities    []string `json:"group_capabilities"`
	OperatorCapabilities []string `json:"operator_capabilities"`
	RecoveryCapabilities []string `json:"recovery_capabilities"`
	// BinaryReplaced is sent, as true, only when the file this process
	// was started from is no longer the one at Path (lv220).
	BinaryReplaced bool `json:"binary_replaced,omitempty"`
}
