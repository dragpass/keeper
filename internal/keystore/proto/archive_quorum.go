// archive_quorum.go — payloads for the org archive-key admin quorum
// (Shamir N-of-M break-glass) actions.
//
//   - archive_key_split  : under a server-signed split decision, Shamir-split
//     the org archive private key into M shares and hybrid-wrap each to an
//     admin's account archive public key. The original is kept until
//     archive_split_finalize deletes it against a signed finalization receipt.
//   - archive_session_begin / _end : create/destroy the coordinator's
//     ephemeral recovery-session keypair.
//   - archive_share_rewrap : an admin re-wraps their own share from their
//     account archive key to the session public key so the coordinator can
//     combine it.
//   - archive_quorum_combine_and_rewrap : the coordinator unwraps N re-wrapped
//     shares with the session private key, reconstructs the archive private
//     key, unwraps the OLD Group DEK, and re-wraps it to the target members.
//     All key material is wiped before returning.
//
// Shares are ~1.7 KB (a Shamir share of the archive private-key PEM), far above
// the RSA-OAEP plaintext limit, so every share is transported as a hybrid
// envelope: wrapped_key = RSA-OAEP(AES key), ciphertext = AES-GCM(share),
// wrapping_alg = the label of that construction.

package proto

import (
	"fmt"
	"time"
)

// WrappedShare is one hybrid-wrapped Shamir share in the split output. The
// share's x-coordinate is embedded (authenticated) inside the ciphertext;
// share_index is echoed as metadata so the server can index shares per admin.
type WrappedShare struct {
	ShareIndex           int    `json:"share_index"`
	WrappedKey           string `json:"wrapped_key"` // Base64 RSA-OAEP(AES key)
	Ciphertext           string `json:"ciphertext"`  // Base64 IV||AES-GCM(share)
	WrappingAlg          string `json:"wrapping_alg"`
	RecipientFingerprint string `json:"recipient_fingerprint"` // hex(sha256(recipient PEM))
	// ProofPublicKey is the Base64 raw Ed25519 public key derived from this
	// share (see ArchiveShareProofKeyInfo). Its holder proves it opened the
	// share by signing with the re-derived private key.
	ProofPublicKey string `json:"proof_public_key"`
	ProofKeyAlg    string `json:"proof_key_alg"`
}

// ArchiveKeySplitRequest — threshold_n of len(recipient_public_keys) split.
// Each recipient PEM is an admin's account archive public key (the coordinator
// may include their own).
type ArchiveKeySplitRequest struct {
	Kind                    string                        `json:"kind,omitempty"`
	ReconfigurationDecision *ReconfigurationSplitDecision `json:"reconfiguration_decision,omitempty"`
	OperationID             string                        `json:"operation_id"`
	// AccountID is the requesting (coordinator) account; the signed split
	// decision and the prepared challenge both bind it.
	AccountID string `json:"account_id,omitempty"`
	// OrgID (0.0.58, optional) splits the org's own archive key when it has
	// one, otherwise the device-wide key. Preparation never deletes the key.
	OrgID               string   `json:"org_id,omitempty"`
	ThresholdN          int      `json:"threshold_n"`
	RecipientPublicKeys []string `json:"recipient_public_keys"`
	// RecipientAccountIDs names the participant account of each recipient key,
	// in the same order.
	RecipientAccountIDs []string `json:"recipient_account_ids,omitempty"`
	// ConfigDigest is the server's quorum configuration digest for the
	// operation; Keeper only binds and journals it.
	ConfigDigest string                `json:"config_digest,omitempty"`
	Decision     *ArchiveSplitDecision `json:"decision,omitempty"`
}

// ArchiveSplitMaxRecipients is the most recipients one split accepts.
const ArchiveSplitMaxRecipients = 32

func (r ArchiveKeySplitRequest) Validate() error {
	if err := requireMessageUUID(r.OperationID, "operation_id"); err != nil {
		return err
	}
	if err := validateArchiveOrgID(r.OrgID); err != nil {
		return err
	}
	if r.ThresholdN < 2 {
		return newValidationError("threshold_n", "must be >= 2")
	}
	if len(r.RecipientPublicKeys) < r.ThresholdN {
		return newValidationError("recipient_public_keys", "must have at least threshold_n entries")
	}
	// The server's participant cap (ariadne splitMaxParticipants). Larger
	// splits held the keychain process lock longer than other Keeper
	// processes wait for it and outlasted the split decision window.
	if len(r.RecipientPublicKeys) > ArchiveSplitMaxRecipients {
		return newValidationError("recipient_public_keys", "must have at most 32 entries")
	}
	for i, pem := range r.RecipientPublicKeys {
		if err := requirePEM(pem, fmt.Sprintf("recipient_public_keys[%d]", i)); err != nil {
			return err
		}
	}
	return nil
}

type ArchiveKeySplitResponseData struct {
	// KeyFingerprint is hex(sha256(public key PEM)) of the key that was split,
	// derived from the private key itself. The server verifies it against the
	// org's active archive key so shares of a wrong / stale key are rejected
	// at setup instead of being discovered at recovery time.
	KeyFingerprint string         `json:"key_fingerprint"`
	Shares         []WrappedShare `json:"shares"`
}

// ArchiveShareRewrapRequest — an admin re-wraps their own hybrid-wrapped share
// (currently under their account archive key) to the recovery session key.
type ArchiveShareRewrapRequest struct {
	SourceTarget      *ArchiveSourceTarget   `json:"source_target,omitempty"`
	SplitOperationID  string                 `json:"split_operation_id,omitempty"`
	RecoveryTarget    *ArchiveRecoveryTarget `json:"recovery_target,omitempty"`
	AccountID         string                 `json:"account_id"`
	OrgID             string                 `json:"org_id"`
	RecoverySessionID string                 `json:"recovery_session_id"`
	Decision          *ArchiveShareDecision  `json:"decision,omitempty"`
	WrappedKey        string                 `json:"wrapped_key"`
	Ciphertext        string                 `json:"ciphertext"`
	WrappingAlg       string                 `json:"wrapping_alg"`
	SessionPublicKey  string                 `json:"session_public_key"`
}

// ValidateWrappingAlg checks the label of the share envelope. The
// requester proof inside the decision was labelled by the server, so its
// label is part of the decision's check.
func (r ArchiveShareRewrapRequest) ValidateWrappingAlg() error {
	return requireWrapLabel(r.WrappingAlg, "wrapping_alg")
}

func (r ArchiveShareRewrapRequest) Validate() error {
	if err := r.ValidateWrappingAlg(); err != nil {
		return err
	}
	if _, err := requireBase64(r.WrappedKey, "wrapped_key"); err != nil {
		return err
	}
	if _, err := requireBase64(r.Ciphertext, "ciphertext"); err != nil {
		return err
	}
	return requirePEM(r.SessionPublicKey, "session_public_key")
}

type ArchiveShareRewrapResponseData struct {
	WrappedKey  string `json:"wrapped_key"`
	Ciphertext  string `json:"ciphertext"`
	WrappingAlg string `json:"wrapping_alg"`
}

// ArchiveSessionBeginRequest — generate the coordinator's ephemeral
// recovery-session keypair and return its public key.
//
// BeginID (optional, lowercase UUID) is the caller's idempotency value for
// one begin attempt, sent again unchanged when the answer was lost. It is
// not a secret and proves nothing. In this version a resend is matched on
// the organization and begin_id only; the account condition comes with the
// account boundary change.
type ArchiveSessionBeginRequest struct {
	ArchiveLoginScope
	OrgID   string `json:"org_id,omitempty"`
	BeginID string `json:"begin_id,omitempty"`
}

// The session slot is per organization, so org_id is required.
func (r ArchiveSessionBeginRequest) Validate() error {
	if err := requireMessageUUID(r.OrgID, "org_id"); err != nil {
		return err
	}
	if r.BeginID == "" {
		return nil
	}
	return requireMessageUUID(r.BeginID, "begin_id")
}

// ArchiveSessionBeginResponseData — Replayed is true when a resend found the
// session its begin_id began still live: the same public key, fingerprint
// and begin time, and the slot's current (possibly shortened) expiry.
// Nothing was generated or written then.
type ArchiveSessionBeginResponseData struct {
	SessionPublicKey string `json:"session_public_key"`
	Fingerprint      string `json:"fingerprint"`
	ExpiresAt        string `json:"expires_at,omitempty"`
	BegunAt          string `json:"begun_at,omitempty"`
	Replayed         bool   `json:"replayed"`
}

// Slot states archive_session_begin's archive_session_active refusal
// reports in ArchiveSessionActiveData.State.
const (
	// ArchiveSessionStateLive: a session key with a trusted, unexpired
	// expiry.
	ArchiveSessionStateLive = "live"
	// ArchiveSessionStateExpiryUnknown: a record this Keeper wrote whose
	// expiry lies beyond any session it starts (a clock moved back).
	ArchiveSessionStateExpiryUnknown = "expiry_unknown"
	// ArchiveSessionStateUnowned: a record this Keeper cannot vouch for (a
	// development-build format, no header, or halves that disagree).
	ArchiveSessionStateUnowned = "unowned"
	// ArchiveSessionStateAbsent and ArchiveSessionStateExpired are reported
	// by archive_session_status only: no slot, and a trusted slot whose
	// expiry has passed (not deleted by the status read).
	ArchiveSessionStateAbsent  = "absent"
	ArchiveSessionStateExpired = "expired"
	// ArchiveSessionStateOtherAccount is reserved for the account boundary
	// change and is not reported by this version.
	ArchiveSessionStateOtherAccount = "other_account"
)

// ArchiveSessionStatusRequest — read OrgID's session slot. Fingerprint
// (optional) asks whether the slot holds that key.
type ArchiveSessionStatusRequest struct {
	ArchiveLoginScope
	OrgID       string `json:"org_id,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

func (r ArchiveSessionStatusRequest) Validate() error {
	if err := requireMessageUUID(r.OrgID, "org_id"); err != nil {
		return err
	}
	if r.Fingerprint == "" {
		return nil
	}
	return validateArchiveSessionFingerprint(r.Fingerprint)
}

// ArchiveSessionStatusResponseData — State is one of absent, live, expired,
// expiry_unknown, unowned (other_account is reserved). Fingerprint is the
// slot key's public key fingerprint, omitted when there is none. ExpiresAt
// and BegunAt are reported for live and expired slots only.
// FingerprintMatches answers the request's fingerprint, when it had one.
// StoredDigest remains in the wire type for compatibility. Status omits it.
// LegacySlotPresent reports the device-wide slot of a Keeper before lv90.
type ArchiveSessionStatusResponseData struct {
	State              string `json:"state"`
	Fingerprint        string `json:"fingerprint,omitempty"`
	StoredDigest       string `json:"stored_digest,omitempty"`
	ExpiresAt          string `json:"expires_at,omitempty"`
	BegunAt            string `json:"begun_at,omitempty"`
	FingerprintMatches *bool  `json:"fingerprint_matches,omitempty"`
	LegacySlotPresent  bool   `json:"legacy_slot_present"`
}

// ArchiveSessionActiveData is the data of an archive_session_active
// refusal. Fingerprint is a public key fingerprint and is omitted when the
// slot has none; ExpiresAt and BegunAt only for a live slot.
type ArchiveSessionActiveData struct {
	State        string `json:"state"`
	Fingerprint  string `json:"fingerprint,omitempty"`
	StoredDigest string `json:"stored_digest,omitempty"`
	ExpiresAt    string `json:"expires_at,omitempty"`
	BegunAt      string `json:"begun_at,omitempty"`
}

// ArchiveSessionEndRequest — destroy one recovery-session keypair.
// Idempotent. OrgID names the organization whose slot is read; Fingerprint
// (required, as begin returned it) names the key that is ended, so an end
// never removes a key it does not name.
type ArchiveSessionEndRequest struct {
	ArchiveLoginScope
	OrgID       string `json:"org_id,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

func (r ArchiveSessionEndRequest) Validate() error {
	if err := requireMessageUUID(r.OrgID, "org_id"); err != nil {
		return err
	}
	return validateArchiveSessionFingerprint(r.Fingerprint)
}

// ArchiveSessionSetExpiryRequest — apply the server's session expires_at
// (RFC 3339) to OrgID's slot, when it holds the session begin returned
// Fingerprint for. The slot's expiry can only move earlier.
type ArchiveSessionSetExpiryRequest struct {
	ArchiveLoginScope
	OrgID       string `json:"org_id,omitempty"`
	Fingerprint string `json:"fingerprint"`
	ExpiresAt   string `json:"expires_at"`
}

func (r ArchiveSessionSetExpiryRequest) Validate() error {
	if err := requireMessageUUID(r.OrgID, "org_id"); err != nil {
		return err
	}
	if err := validateArchiveSessionFingerprint(r.Fingerprint); err != nil {
		return err
	}
	if _, err := time.Parse(time.RFC3339, r.ExpiresAt); err != nil {
		return newValidationError("expires_at", "must be an RFC 3339 time")
	}
	return nil
}

type ArchiveSessionSetExpiryResponseData struct {
	ExpiresAt string `json:"expires_at"`
}

// The session fingerprint is hex(sha256(public key PEM)) in lowercase, as
// begin returns it and Keeper compares it; any other spelling is refused
// rather than read as a fingerprint that never matches.
func validateArchiveSessionFingerprint(fingerprint string) error {
	if len(fingerprint) != 64 {
		return newValidationError("fingerprint", "must be 64 lowercase hex characters")
	}
	for i := 0; i < len(fingerprint); i++ {
		c := fingerprint[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return newValidationError("fingerprint", "must be 64 lowercase hex characters")
		}
	}
	return nil
}

type ArchiveSessionEndResponseData struct {
	Ended                 bool `json:"ended"`
	SlotWithoutExpiryKept bool `json:"slot_without_expiry_kept,omitempty"`
}

// ArchiveSessionDiscardRequest deletes the key of OrgID's slot whose
// fingerprint is Fingerprint, after the user confirmed losing whatever
// recovery attempt it belongs to: an orphan key, or a slot whose expiry or
// record Keeper cannot trust. confirm_discard must be true; the App sets it
// only after the user's confirmation, which Keeper cannot verify.
//
// The request accepts exactly one of Fingerprint and StoredDigest. Discard
// deletes an owned slot only by its current fingerprint. A digest-only
// request can identify neither the key for discard nor an unknown owner.
type ArchiveSessionDiscardRequest struct {
	ArchiveLoginScope
	OrgID          string `json:"org_id,omitempty"`
	Fingerprint    string `json:"fingerprint,omitempty"`
	StoredDigest   string `json:"stored_digest,omitempty"`
	ConfirmDiscard bool   `json:"confirm_discard"`
}

func (r ArchiveSessionDiscardRequest) Validate() error {
	if err := requireMessageUUID(r.OrgID, "org_id"); err != nil {
		return err
	}
	switch {
	case r.Fingerprint != "" && r.StoredDigest != "":
		return newValidationError("stored_digest", "must not be sent with fingerprint")
	case r.StoredDigest != "":
		if err := validateArchiveSessionFingerprint(r.StoredDigest); err != nil {
			return newValidationError("stored_digest", "must be 64 lowercase hex characters")
		}
	default:
		if err := validateArchiveSessionFingerprint(r.Fingerprint); err != nil {
			return err
		}
	}
	if !r.ConfirmDiscard {
		return newValidationError("confirm_discard", "must be true")
	}
	return nil
}

type ArchiveSessionDiscardResponseData struct {
	// Discarded is true when the named key was there and is now gone;
	// false when the slot was already empty.
	Discarded bool `json:"discarded"`
}

// ArchiveSessionLegacyDiscardRequest preserves the legacy RPC shape for
// older callers. Confirmation does not identify the original slot owner.
type ArchiveSessionLegacyDiscardRequest struct {
	ArchiveLoginScope
	ConfirmDiscard bool `json:"confirm_discard"`
}

func (r ArchiveSessionLegacyDiscardRequest) Validate() error {
	if !r.ConfirmDiscard {
		return newValidationError("confirm_discard", "must be true")
	}
	return nil
}

type ArchiveSessionLegacyDiscardResponseData struct {
	// A successful legacy response means the slot was absent; Discarded is false.
	Discarded bool `json:"discarded"`
}

// RewrappedShareInput — one share re-wrapped to the session public key, as
// submitted by an approving admin. The x-coordinate is inside the ciphertext.
type RewrappedShareInput struct {
	WrappedKey  string `json:"wrapped_key"`
	Ciphertext  string `json:"ciphertext"`
	WrappingAlg string `json:"wrapping_alg"`
}

// ArchiveQuorumCombineAndRewrapRequest — coordinator combine + re-grant.
//
//	RewrappedShares: >= threshold shares, each hybrid-wrapped to the session
//	                 public key (unwrappable with the session private slot).
//	WrappedOldDEKB64: OLD Group DEK RSA-OAEP-wrapped to the archive public key
//	                 (the org_owner_archive grant's encrypted_group_dek).
//	Recipients / OwnerAccountID: the re-grant recipients in the pin-carrying
//	                 shape of dek_unwrap_and_rewrap_for_many. The flat
//	                 recipient_public_keys list was removed in 0.0.58.
type ArchiveQuorumCombineAndRewrapRequest struct {
	ArchiveLoginScope
	RecoverySessionID string                `json:"recovery_session_id"`
	Decision          *GroupRewrapDecision  `json:"decision,omitempty"`
	RewrappedShares   []RewrappedShareInput `json:"rewrapped_shares"`
	WrappedOldDEKB64  string                `json:"wrapped_old_dek_b64"`
	WrappingAlg       string                `json:"wrapping_alg"` // the label of WrappedOldDEKB64
	Recipients        []DEKRewrapRecipient  `json:"recipients"`
	OwnerAccountID    string                `json:"owner_account_id,omitempty"`
	// GrantContext (0.0.58, optional) is the context of wrapped_old_dek_b64;
	// every re-grant carries the same label.
	GrantContext *GrantContext `json:"grant_context,omitempty"`
}

// ValidateWrappingAlg checks the label of the old grant and of every share.
func (r ArchiveQuorumCombineAndRewrapRequest) ValidateWrappingAlg() error {
	if err := requireWrapLabel(r.WrappingAlg, "wrapping_alg"); err != nil {
		return err
	}
	for i, s := range r.RewrappedShares {
		if err := requireWrapLabel(s.WrappingAlg, fmt.Sprintf("rewrapped_shares[%d].wrapping_alg", i)); err != nil {
			return err
		}
	}
	return nil
}

func (r ArchiveQuorumCombineAndRewrapRequest) Validate() error {
	if err := r.ValidateWrappingAlg(); err != nil {
		return err
	}
	if err := validateGrantContext(r.GrantContext, "grant_context"); err != nil {
		return err
	}
	if len(r.RewrappedShares) < 2 {
		return newValidationError("rewrapped_shares", "must have at least 2 shares")
	}
	for i, s := range r.RewrappedShares {
		if _, err := requireBase64(s.WrappedKey, fmt.Sprintf("rewrapped_shares[%d].wrapped_key", i)); err != nil {
			return err
		}
		if _, err := requireBase64(s.Ciphertext, fmt.Sprintf("rewrapped_shares[%d].ciphertext", i)); err != nil {
			return err
		}
	}
	if _, err := requireBase64(r.WrappedOldDEKB64, "wrapped_old_dek_b64"); err != nil {
		return err
	}
	if err := requireOptionalAccountUUID(r.OwnerAccountID, "owner_account_id"); err != nil {
		return err
	}
	if len(r.Recipients) == 0 {
		return newValidationError("recipients", "must not be empty")
	}
	return validateRewrapRecipients(r.Recipients, r.OwnerAccountID)
}

// QuorumRewrapGrant — one re-grant produced by combine, parallel to a recipient.
type QuorumRewrapGrant struct {
	RecipientFingerprint string `json:"recipient_fingerprint"`
	EncryptedGroupDEKB64 string `json:"encrypted_group_dek_b64"`
	WrappingAlg          string `json:"wrapping_alg"`
}

type ArchiveQuorumCombineAndRewrapResponseData struct {
	Grants []QuorumRewrapGrant `json:"grants"`
}

// ArchiveLoginScope identifies the App login that initiated a slot operation.
// The paired caller captures it before dispatch. Keeper compares it under lock.
type ArchiveLoginScope struct {
	AppLogin ArchiveLoginIdentity `json:"app_login,omitzero"`
}

func (s ArchiveLoginScope) InitiatingArchiveLogin() ArchiveLoginIdentity { return s.AppLogin }
