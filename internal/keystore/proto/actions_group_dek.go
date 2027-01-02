// Group DEK protocol actions.

package proto

const (
	// DEKRewrapWithOldKeyToSelf: the recovery rewrap with no caller-chosen
	// target. The Keeper wraps to its own active account key, and only after
	// save_session_code promoted the recovered keypair; a caller cannot use
	// the recovered old key to wrap grants to a key of its choosing.
	//   Inputs: challenge_token + signature + recovery_handle +
	//           encrypted_group_dek + wrapping_alg
	//   Output: new_encrypted_group_dek + wrapping_alg
	ActionDEKRewrapWithOldKeyToSelf = "dek_rewrap_with_old_key_to_self"

	// Group DEK opaque handle.
	//
	// GroupSessionOpen:   takes wrapped_group_dek and (with the active
	//                     Keychain priv key) RSA-OAEP-unwraps to keep the
	//                     raw 32B in Keeper memguard. Returns a 32B random
	//                     handle ID (Base64) and expires_at_ms (Unix ms).
	//                     The Extension never sees the raw bytes.
	// GroupSessionClose:  destroys and removes the handle. Idempotent
	//                     (missing handles are OK).
	//
	// Subsequent aes_* actions (4 of them) take group_handle instead of
	// group_dek_b64 and run AES-GCM against the same key material. The raw
	// Group DEK Base64 does not live in the Extension JS heap.
	//
	ActionGroupSessionOpen  = "group_session_open"
	ActionGroupSessionClose = "group_session_close"

	// Closes surfaces where admin actions (adminCreateOrg / adminCreateGroup
	// / adminInviteMember / adminRotateDek) had the raw 32B Group DEK
	// living in the Extension JS heap. Replaced by Keeper composite actions.
	//
	// GroupDEKGenerateAndOpen: generate a new 32B Group DEK + register it
	//                          with GroupSessionStore + RSA-OAEP-wrap it
	//                          with my own public key. Response contains
	//                          only the handle + wrappedForMe — raw is
	//                          never in the response.
	// DEKRewrapForMember:      unwrap my wrapped Group DEK with the
	//                          Keychain priv → wrap with the peer's public
	//                          key. The raw briefly lives only in Keeper
	//                          memory; the response contains only the new
	//                          wrap.
	// DEKUnwrapAndRewrapForMany: the multi-recipient variant of
	//                          DEKRewrapForMember. Unwrap my wrapped Group DEK
	//                          once with the Keychain priv, then RSA-OAEP wrap
	//                          it to each recipient public key in the list. The
	//                          raw is unwrapped once and lives only in Keeper
	//                          memory; the response carries only the parallel
	//                          list of new wraps. Used by adminRotateDek to
	//                          wrap the OLD Group DEK to every member + the org
	//                          archive key without the raw ever entering the
	//                          Extension JS heap.
	ActionGroupDEKGenerateAndOpen   = "group_dek_generate_and_open"
	ActionDEKRewrapForMember        = "dek_rewrap_for_member"
	ActionDEKRewrapToPendingKey     = "dek_rewrap_to_pending_key"
	ActionDEKUnwrapAndRewrapForMany = "dek_unwrap_and_rewrap_for_many"
	ActionGroupRewrapPrepare        = "group_rewrap_prepare"

	// GroupDecryptToClipboard: the AAD-free Group drag open. Refused with
	// TOKEN_LEGACY_REFUSED: its tokens carry no authenticated expiry. Kept
	// registered so an old caller gets that code, not "unknown action".
	ActionGroupDecryptToClipboard  = "group_decrypt_to_clipboard"
	ActionGroupDisplayPrepare      = "group_display_prepare"
	ActionGroupDisplayExecute      = "group_display_execute"
	ActionAuditGroupDisplayPrepare = "audit_group_display_prepare"
	ActionAuditGroupDisplayExecute = "audit_group_display_execute"

	// GroupEncrypt: the AAD-free Group drag seal. Refused with
	// TOKEN_LEGACY_REFUSED; a token it made could not be opened.
	ActionGroupEncrypt = "group_encrypt"

	// Bound drag tokens (proto/bound_token.go). The Keeper builds the AAD
	// `dragpass.drag.token|1|group|<org>|<group>|<dek_version>|<table or ->|<expiry>`
	// from the structured fields, refuses an expired token_expiry, and holds a
	// labeled handle to the named scope. No caller supplies an AAD.
	//
	// GroupEncryptBound
	//   Inputs: group_handle, org_id, group_id, dek_version, audit_table_id?,
	//           token_expiry (`never` or Unix seconds), plaintext_b64
	//   Output: {iv_b64(12B), ciphertext_b64}
	ActionGroupEncryptBound = "group_encrypt_bound"
	// GroupDecryptBoundToClipboard
	//   Inputs: the same scope fields, iv_b64, ciphertext_b64, clipboard_ttl_ms
	//   Output: {copied, clipboard_ttl_ms}
	ActionGroupDecryptBoundToClipboard = "group_decrypt_bound_to_clipboard"

	// GroupEncryptWithAAD: AAD-binding variant of GroupEncrypt. AES-GCM-seals
	// plaintext under the raw Group DEK behind the opaque handle with a caller-
	// supplied AAD bound into the GCM tag. The AAD carries the sealed payload's
	// canonical context (scope_id|entry_id|payload_kind|schema_version|dek_version)
	// so a ciphertext cannot be swapped to a different context without failing to
	// open. AAD is required — a nil/empty AAD is what GroupEncrypt already covers.
	//   Inputs: group_handle, plaintext_b64, aad_b64
	//   Output: {iv_b64(12B), ciphertext_b64}
	// The plaintext lives only in the request and briefly in Keeper memory
	// (zeroized after sealing); it never appears in the response or logs. The AAD
	// is public context material (not secret). The raw Group DEK never crosses IPC.
	ActionGroupEncryptWithAAD = "group_encrypt_with_aad"

	// Audit-only Group DEK versions (0.0.58). A handle opened from a grant
	// whose grant_context names audit_only_v1 refuses group_encrypt and
	// group_decrypt_to_clipboard with GROUP_POLICY_AUDIT_ONLY, and serves only
	// these two. Each takes the
	// version and table structurally (org_id, group_id, dek_version, table_id,
	// table_b64) and never an AAD; the Keeper builds the AAD
	// `dragpass.drag.audit|1|<org>|<group>|<dek_version>|<table_id>` and the
	// token key HKDF-SHA256(Group DEK, SHA-256(table), AAD). Each requires a
	// server signature that is consumed once in this process: a table receipt
	// (60 s, keyed by table id) to seal, a decrypt permit (30 s, keyed by
	// permit id) to open. Requests are decoded strictly.
	//
	// GroupEncryptAudit
	//   Inputs: group_handle, org_id, group_id, dek_version, table_id,
	//           table_b64 (256B), receipt, plaintext_b64
	//   Output: {iv_b64(12B), ciphertext_b64}
	ActionGroupEncryptAudit = "group_encrypt_audit"
	// GroupDecryptAuditToClipboard
	//   Inputs: the token context, permit, iv_b64, ciphertext_b64,
	//           clipboard_ttl_ms
	//   Output: {copied, clipboard_ttl_ms}
	ActionGroupDecryptAuditToClipboard = "group_decrypt_audit_to_clipboard"
)
