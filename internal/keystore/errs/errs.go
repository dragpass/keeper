// Package errs maps internal failures to stable protocol error codes.
package errs

import (
	"errors"

	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/sessions"
)

// ErrorCode is the coarse category token placed in the `error_code` field
// of a Native Messaging response. The Extension branches only on this value
// and uses the message for user-facing copy or diagnostic logs.
type ErrorCode string

const (
	// ErrCodeValidation: payload format / length / required-field validation
	// failed. Extension-side bug or a call to an incompatible action. Retry
	// is pointless.
	ErrCodeValidation ErrorCode = "validation_error"

	// ErrCodeNotFound: the requested resource (secret slot, session handle,
	// server key version) does not exist. The Extension typically tries
	// bootstrapping / re-login.
	ErrCodeNotFound ErrorCode = "not_found"

	// ErrCodeExpiredSession: the handle's TTL has expired. The Extension
	// should call store.Open again to obtain a fresh handle and then retry.
	ErrCodeExpiredSession ErrorCode = "expired_session"

	// ErrCodeCryptoFailure: AES-GCM decrypt failure, RSA-OAEP failure, or
	// signature verification failure. Wrong wrap_key / user key, or tampered
	// payload. Retry is pointless.
	ErrCodeCryptoFailure ErrorCode = "crypto_failure"

	// ErrCodeStorageFailure: OS Keychain access denied, file permission,
	// or other storage I/O level errors. The Extension prompts the user
	// about permissions.
	ErrCodeStorageFailure ErrorCode = "storage_failure"

	// ErrCodeKeyringLocked: the Linux keyring stayed locked for the whole
	// unlock wait of a request, or the unlock was cancelled. The action did
	// not run. The client asks the user to unlock the keyring and try
	// again; nothing is wrong with Keeper or its items.
	ErrCodeKeyringLocked ErrorCode = "keyring_locked"

	// ErrCodeOwnerUnavailable — a proxying host could reach no Keeper owner
	// for the frame (lv210): the owner it proxied to is gone and the owner
	// choice could not be made in time. The frame was sent to no owner and
	// nothing ran. Only a proxy host answers it.
	ErrCodeOwnerUnavailable ErrorCode = "owner_unavailable"
	// ErrCodeChatSessionSuperseded — the request met a committed (or
	// committing) chat login that it does not belong to.
	ErrCodeChatSessionSuperseded ErrorCode = "chat_session_superseded"

	// ErrCodeUnsupported: unsupported action or protocol version. The
	// Extension prompts the user to upgrade Keeper.
	ErrCodeUnsupported ErrorCode = "unsupported"

	// ErrCodeArchiveSplitAuthorityRequired: archive_key_split had no valid
	// prepared challenge and server-signed split decision for this exact
	// request. No archive private key or split journal was read, written or
	// returned.
	ErrCodeArchiveSplitAuthorityRequired ErrorCode = "archive_split_authority_required"

	// ErrCodeArchiveSplitCleanupPending: archive_split_finalize accepted the
	// finalization receipt but could not finish deleting the original archive
	// private key or its split journal. The journal is kept; retrying with the
	// same receipt repeats the deletion. Never a completed finalization.
	ErrCodeArchiveSplitCleanupPending ErrorCode = "archive_split_cleanup_pending"

	// ErrCodeArchiveSessionExpired: the recovery-session key slot's expiry
	// has passed. The slot was deleted; the session cannot be combined and a
	// new session needs a new archive_session_begin.
	ErrCodeArchiveSessionExpired ErrorCode = "archive_session_expired"

	// ErrCodeArchiveSessionExpiryUnknown: the recovery-session key slot has
	// no expiry this Keeper can trust (no header, an unparsable one, or an
	// expiry beyond the Keeper-side bound). It was not used and not deleted.
	ErrCodeArchiveSessionExpiryUnknown ErrorCode = "archive_session_expiry_unknown"

	// ErrCodeArchiveKeySlotIncomplete: archive_key_generate found the org's
	// archive private key without its public key (an interrupted write).
	// Nothing was generated or changed; the slot needs inspection.
	ErrCodeArchiveKeySlotIncomplete ErrorCode = "archive_key_slot_incomplete"

	// ErrCodeArchiveKeyRotationPending: archive_key_generate found a staged
	// rotation for the org. Nothing was generated or changed; the rotation
	// is committed or aborted first.
	ErrCodeArchiveKeyRotationPending ErrorCode = "archive_key_rotation_pending"

	// ErrCodeArchiveKeyPrivateAbsent: archive_key_generate found only the
	// org's archive public key (a quorum split finalized and removed the
	// private key). There is no usable key here and none was generated.
	ErrCodeArchiveKeyPrivateAbsent ErrorCode = "archive_key_private_absent"

	// ErrCodeArchiveReconfigurationPending: the org has a staged legacy
	// quorum reconfiguration (lv90), or a reconfiguration journal of another
	// operation. Nothing was generated or changed.
	ErrCodeArchiveReconfigurationPending ErrorCode = "archive_reconfiguration_pending"

	// ErrCodeArchiveSessionLegacySlotPresent: archive_session_begin found the
	// device-wide recovery-session slot of a Keeper before lv90. It may hold
	// the session key of an in-flight recovery of an unknown organization, so
	// nothing was generated, deleted or moved.
	ErrCodeArchiveSessionLegacySlotPresent ErrorCode = "archive_session_legacy_slot_present"

	// ErrCodeArchiveSessionActive: archive_session_begin found the
	// organization's slot holding a key it must not replace: a live session,
	// or a slot whose expiry or record Keeper cannot trust. Nothing was
	// generated, replaced or deleted; data says what the slot holds.
	ErrCodeArchiveSessionOtherOwner       ErrorCode = "archive_session_other_owner"
	ErrCodeArchiveSessionOwnerUnknown     ErrorCode = "archive_session_owner_unknown"
	ErrCodeArchiveSessionLoginUnavailable ErrorCode = "archive_session_login_unavailable"
	ErrCodeArchiveSessionActive           ErrorCode = "archive_session_active"

	// ErrCodeArchiveSessionChanged: archive_session_discard named a key the
	// organization's slot no longer holds (another key took its place after
	// the user confirmed). Nothing was deleted.
	ErrCodeArchiveSessionChanged ErrorCode = "archive_session_changed"

	// ErrCodeInternal: an unexpected error that does not fall into the above
	// categories. If reproducible, target for a bug report.
	ErrCodeInternal ErrorCode = "internal_error"

	// ErrCodePasswordInvalid: the password does not open the server's
	// password-wrapped DEK. Returned where a crypto_failure would not say
	// whether the password or a server signature was at fault.
	ErrCodePasswordInvalid ErrorCode = "password_invalid"

	// ErrCodeRecoveryKeyMismatch: the typed recovery key does not open the
	// account's stored bundle, the bundle does not parse, or the keys inside
	// are not the account's. One code for all three: which one it was is not
	// said. Nothing was wrapped.
	ErrCodeRecoveryKeyMismatch ErrorCode = "recovery_key_mismatch"

	// ErrCodeSignupPending: a signup key is staged on this device and the
	// prepare input is not the one that staged it (Q8). Nothing was written.
	// The App signs in with the staged key, or aborts it once the server
	// refused the signup.
	ErrCodeSignupPending ErrorCode = "signup_pending"

	// ErrCodeAccountKeyStaged: the operation needs the active account key, but
	// the account key the server may hold is still staged. Signing in promotes
	// it; nothing was written.
	ErrCodeAccountKeyStaged ErrorCode = "account_key_staged"

	// ErrCodeAccountKeyRotationPending: the operation needs the account key,
	// but a rotation left a pending key the server may already hold. The App
	// finishes or drops the rotation first; nothing was written. Also the
	// answer to any use of the active keys, and to an abort, while a
	// promotion stopped between two writes: only finishing it helps then.
	ErrCodeAccountKeyRotationPending ErrorCode = "account_key_rotation_pending"

	// ErrCodePeerKeyChanged: a wrap named a peer account whose public key no
	// longer matches the pinned fingerprint, and no valid rotation chain
	// explains the change (account key trust v1, D3 `changed`). Nothing was
	// wrapped and the pin was left as it was. The Extension stops the whole
	// flow — invite, rotation, backfill, DM — rather than continuing with the
	// remaining members, and surfaces the two fingerprints for a human to
	// compare. There is no retry and no bypass: the user either confirms the
	// new key through peer_key_pin_verify or forgets the peer.
	//
	// Also a wrap whose encryption key the peer's signing key does not vouch
	// for (encryption_key_signature missing or failing): a key nobody
	// accepted stands where the peer's should. It carries no data, because
	// there are no two signing keys to compare.
	ErrCodePeerKeyChanged ErrorCode = "peer_key_changed"

	// ErrCodePeerKeyUnverified: strict mode is on and the peer's pin is
	// `tofu` or `rotated` rather than `verified`. A policy refusal, not a
	// detected substitution, so the Extension asks the user to complete the
	// out-of-band check. Reserved by this release for the strict-mode toggle,
	// which ships separately; the code is in the enum so both sides can be
	// written against one stable spelling.
	ErrCodePeerKeyUnverified ErrorCode = "peer_key_unverified"

	// ErrCodePeerKeyOwnerMismatch: the request carried an `owner_account_id`
	// that is not the one this device recorded the first time it was given
	// one (account key trust v1, owner TOFU). The owner half of a pin's
	// keyring name originally comes from the server, so a server that reports
	// a different account id would push every lookup into an empty namespace
	// where every peer reads as a first observation and TOFU waves the wrap
	// through. Nothing was wrapped, no pin was read or written, and no pin
	// list was returned. The only way to change the recorded owner is
	// `peer_key_owner_reset` from the extension options page.
	ErrCodePeerKeyOwnerMismatch ErrorCode = "peer_key_owner_mismatch"

	// ErrCodeChatRuntimeBusy, ErrCodeChatRuntimeLeaseRequired and
	// ErrCodeChatRuntimeRevoked are the chat runtime lease refusals
	// (keystore/chat_runtime.go). Nothing ran.
	ErrCodeChatRuntimeBusy          ErrorCode = "chat_runtime_busy"
	ErrCodeChatRuntimeLeaseRequired ErrorCode = "chat_runtime_lease_required"
	ErrCodeChatRuntimeRevoked       ErrorCode = "chat_runtime_revoked"

	// ErrCodeChatAppCallerRequired: a Native Messaging frame (the Extension,
	// stdio or proxied) asked for an action only the App caller may run.
	// Nothing ran.
	ErrCodeChatAppCallerRequired ErrorCode = "chat_app_caller_required"

	// ErrCodeKeyTransparency*: a key change the Keeper's trust file does not
	// let through. A leaf entering an MLS group is refused for the same reasons
	// under the ErrCodeChatMLSKeyTransparency* spellings in chat.go; both sets
	// are on the wire and neither can be renamed.
	ErrCodeKeyTransparencyUnverified   ErrorCode = "key_transparency_unverified"
	ErrCodeKeyTransparencyFork         ErrorCode = "key_transparency_fork"
	ErrCodeKeyTransparencyTrustInvalid ErrorCode = "key_transparency_trust_invalid"
)

// CodeForError inspects an error and returns the matching coarse code.
// Unknown errors map to ErrCodeInternal. nil → "" (callers on the success
// branch should not call this).
//
// Mapping policy:
//
//   - *proto.ValidationError              → ErrCodeValidation
//   - keychain.ErrSecretNotFound /
//     keychain.ErrServerKeyVersionNotFound /
//     sessions.ErrRecoverySessionNotFound /
//     sessions.ErrGroupSessionNotFound    → ErrCodeNotFound
//   - sessions.ErrRecoverySessionExpired /
//     sessions.ErrGroupSessionExpired     → ErrCodeExpiredSession
//   - keychain.ErrAccountKeyRotationPending → ErrCodeAccountKeyRotationPending
//   - keychain.ErrAccountKeyStaged        → ErrCodeAccountKeyStaged
//   - all others                           → ErrCodeInternal
//
// crypto_failure / storage_failure / unsupported are assigned by the caller
// directly via CodeResponse(ErrCodeCryptoFailure, ...) at stages where few
// explicit sentinels are categorized.
func CodeForError(err error) ErrorCode {
	if err == nil {
		return ""
	}
	if proto.IsValidationError(err) {
		return ErrCodeValidation
	}
	switch {
	case errors.Is(err, keychain.ErrSecretNotFound),
		errors.Is(err, keychain.ErrServerKeyVersionNotFound),
		errors.Is(err, sessions.ErrRecoverySessionNotFound),
		errors.Is(err, sessions.ErrRecoveryKeySessionNotFound),
		errors.Is(err, sessions.ErrGroupSessionNotFound):
		return ErrCodeNotFound
	case errors.Is(err, keychain.ErrKeyringLocked),
		errors.Is(err, keychain.ErrKeyringOutcomeUnknown):
		// lv175: the keyring was locked or a write's outcome is unknown;
		// never an absent item. Deliberately not ErrCodeKeyringLocked: that
		// code says the action did not run, and this call failed inside it.
		return ErrCodeStorageFailure
	case errors.Is(err, keychain.ErrAccountKeyRotationPending):
		return ErrCodeAccountKeyRotationPending
	case errors.Is(err, keychain.ErrAccountKeyStaged):
		return ErrCodeAccountKeyStaged
	case errors.Is(err, sessions.ErrRecoverySessionExpired),
		errors.Is(err, sessions.ErrRecoveryKeySessionExpired),
		errors.Is(err, sessions.ErrGroupSessionExpired):
		return ErrCodeExpiredSession
	}
	return ErrCodeInternal
}

// Response shapes err into a Native Messaging response envelope. If err is
// nil it returns success=false with an empty message (defensive guard —
// callers should not pass nil).
//
// The message (`Error` field) uses err.Error() verbatim — handlers are
// responsible for sanitizing. The code uses CodeForError mapping.
//
// Named simply `Response` to avoid package stuttering
// (`errs.ErrorResponse`).
func Response(err error) proto.BaseResponse {
	if err == nil {
		return proto.BaseResponse{Success: false}
	}
	return proto.BaseResponse{
		Success:   false,
		Error:     err.Error(),
		ErrorCode: string(CodeForError(err)),
	}
}

// CodeResponse is used when the caller wants to assign an explicit code.
// Use it when a handler categorizes errors directly for categories that
// CodeForError cannot auto-map (crypto_failure, storage_failure, unsupported).
//
// Named simply `CodeResponse` to avoid package stuttering
// (`errs.ErrorCodeResponse`).
func CodeResponse(code ErrorCode, message string) proto.BaseResponse {
	return proto.BaseResponse{
		Success:   false,
		Error:     message,
		ErrorCode: string(code),
	}
}

const callerGoneMessage = "the caller stopped waiting; the request was not run"

// CallerGone is the refusal of a request whose caller left before it was
// admitted (lv173). It is never delivered (the connection is closed or past
// its write deadline), so it reuses the generic code and names nothing from
// the request.
func CallerGone() proto.BaseResponse {
	return CodeResponse(ErrCodeInternal, callerGoneMessage)
}

// IsCallerGone reports whether resp is the CallerGone refusal. Its wire code
// is the generic one, so only this tells a log line why the request was
// refused.
func IsCallerGone(resp proto.BaseResponse) bool {
	return resp.ErrorCode == string(ErrCodeInternal) && resp.Error == callerGoneMessage
}
