// group_dek_models.go — Group DEK RSA wrap/unwrap + Recovery composites +
// admin raw-free composite action payloads.

package proto

type DEKRewrapWithOldKeyToSelfRequest struct {
	ChallengeToken    string `json:"challenge_token"`
	Signature         string `json:"signature"`
	RecoveryHandle    string `json:"recovery_handle"`
	EncryptedGroupDEK string `json:"encrypted_group_dek"`
	// WrappingAlg is the label of EncryptedGroupDEK.
	WrappingAlg      string `json:"wrapping_alg"`
	ServerKeyVersion uint   `json:"server_key_version,omitempty"`
	// GrantContext (0.0.58, optional) names the version this grant belongs to
	// and the policy it was wrapped under; absent is legacy (empty OAEP label).
	GrantContext *GrantContext `json:"grant_context,omitempty"`
}

// ValidateWrappingAlg checks the label next to the wrap to open.
func (r DEKRewrapWithOldKeyToSelfRequest) ValidateWrappingAlg() error {
	return requireWrapLabel(r.WrappingAlg, "wrapping_alg")
}

func (r DEKRewrapWithOldKeyToSelfRequest) Validate() error {
	if err := r.ValidateWrappingAlg(); err != nil {
		return err
	}
	if err := requireString(r.ChallengeToken, "challenge_token"); err != nil {
		return err
	}
	if err := requireString(r.Signature, "signature"); err != nil {
		return err
	}
	if err := requireHandle(r.RecoveryHandle, "recovery_handle"); err != nil {
		return err
	}
	if _, err := requireBase64(r.EncryptedGroupDEK, "encrypted_group_dek"); err != nil {
		return err
	}
	return validateGrantContext(r.GrantContext, "grant_context")
}

type DEKRewrapWithOldKeyResponseData struct {
	// NewEncryptedGroupDEK is the Base64 of the raw Group DEK
	// RSA-OAEP-SHA256-wrapped with the new encryption key. Stored as-is
	// in the server group_member_deks.encrypted_group_dek.
	NewEncryptedGroupDEK string `json:"new_encrypted_group_dek"`
	WrappingAlg          string `json:"wrapping_alg"`
}

// ────────────────────────────────────────────────────────────────────────
// Group DEK raw-free composite actions
//
// Models for the 2 composite actions that keep the raw 32B Group DEK out
// of the Extension JS heap during admin actions (org/group create, member
// invite, DEK rotate).
// ────────────────────────────────────────────────────────────────────────

// GroupDEKGenerateAndOpenRequest — generates a new 32B Group DEK inside
// the Keeper, registers it with GroupSessionStore, and at the same time
// RSA-OAEP-wraps it with the caller's encryption key and returns the result.
// my_public_key is the caller's signing key: it says whose key is meant.
// The raw bytes are never in the response and do not live in the
// Extension JS heap.
//
// Usage: adminCreateOrg / adminCreateGroup — issue a new group DEK and
// immediately wrap it with the caller's own public key to attach to the
// server createOrg/createGroup body.
type GroupDEKGenerateAndOpenRequest struct {
	MyPublicKey string `json:"my_public_key"`
	// GrantContext (0.0.58, optional) is the version the new DEK will become.
	// With the audit-only policy the wrap carries its label and the Keeper
	// opens its own wrap once before answering, so a grant nobody can open is
	// never handed out. my_public_key must be this Keeper's own key for every
	// policy.
	GrantContext *GrantContext `json:"grant_context,omitempty"`
}

func (r GroupDEKGenerateAndOpenRequest) Validate() error {
	if err := requirePEM(r.MyPublicKey, "my_public_key"); err != nil {
		return err
	}
	if r.GrantContext.IsDecryptOnly() {
		return newValidationError("grant_context.policy", "a new Group DEK is never decrypt-only")
	}
	return validateGrantContext(r.GrantContext, "grant_context")
}

type GroupDEKGenerateAndOpenResponseData struct {
	GroupHandle       string `json:"group_handle"`
	ExpiresAtMs       int64  `json:"expires_at_ms"`
	EncryptedForMeB64 string `json:"encrypted_for_me_b64"`
	WrappingAlg       string `json:"wrapping_alg"`
}

// DEKRewrapForMemberRequest — unwraps my wrapped Group DEK with the
// Keychain private key and re-wraps with the peer's encryption key. The raw
// Group DEK lives only briefly in Keeper memory; the response includes
// only the new RSA-OAEP wrap.
//
// Usage: adminInviteMember — re-wrap my group DEK with the invitee's
// public key.
//
// The rotation member loop (adminRotateDek) would arguably be better
// served by a wrap_from_handle flow since the new raw is already in the
// store as a handle. In the current implementation we instead feed the
// encrypted_for_me_b64 from a generate_and_open response back into this
// action, producing an equivalent raw-free flow (one extra unwrap+wrap
// round-trip, but no raw exposure).
//
// The account key trust fields are optional only for a self wrap: a request
// that names no account must target this Keeper's own active or staged
// account key, which the Keeper checks against its keychain. Any other target
// needs both account ids, so the peer key pin is consulted. Without that
// check a Native Messaging caller could receive the Group DEK under a key it
// holds and open bound tokens offline.
type DEKRewrapForMemberRequest struct {
	WrappedForMeB64 string `json:"wrapped_for_me_b64"`
	// WrappingAlg is the label of WrappedForMeB64.
	WrappingAlg string `json:"wrapping_alg"`
	// OtherPublicKey is the recipient's signing key (PEM), which the pin
	// knows. The wrap goes to OtherEncryptionPublicKey, which a peer's signing
	// key has to vouch for with OtherEncryptionKeySignature
	// (AccountEncryptionKeyCanonical). Both are ignored for this Keeper's own
	// account: it wraps to the encryption key in its keychain.
	OtherPublicKey              string               `json:"other_public_key"`
	OtherEncryptionPublicKey    string               `json:"other_encryption_public_key,omitempty"`
	OtherEncryptionKeySignature string               `json:"other_encryption_key_signature,omitempty"`
	Operation                   string               `json:"operation,omitempty"`
	SourceKind                  string               `json:"source_kind,omitempty"`
	Decision                    *GroupRewrapDecision `json:"decision,omitempty"`
	// OwnerAccountID scopes the pin. Pins belong to the account doing the
	// wrapping, so two accounts sharing a device keep separate trust records.
	OwnerAccountID string `json:"owner_account_id,omitempty"`
	// OtherAccountID names the peer being wrapped to. Its presence is what
	// turns pin enforcement on.
	OtherAccountID string `json:"other_account_id,omitempty"`
	// RotationStatements is the chain that explains a key change, fetched
	// from the server only when the pin and the served key already disagree.
	// Absent means no rotation is claimed.
	RotationStatements []KeyRotationStatement   `json:"rotation_statements,omitempty"`
	EnrollmentEvidence *KeyTransparencyEvidence `json:"enrollment_evidence,omitempty"`
	// EncryptionKeyEvidence is the log proof of the statement for
	// OtherEncryptionPublicKey, asked for with a Key Transparency trust file
	// until the pin records one for this pair of keys.
	EncryptionKeyEvidence *KeyTransparencyEvidence `json:"encryption_key_evidence,omitempty"`
	// GrantContext (0.0.58, optional) is the context of wrapped_for_me_b64.
	// The new wrap carries the same label: a rewrap cannot change a grant's
	// policy, and there is no field to ask it to.
	GrantContext *GrantContext `json:"grant_context,omitempty"`
}

// ValidateWrappingAlg checks the label next to the wrap to open.
func (r DEKRewrapForMemberRequest) ValidateWrappingAlg() error {
	return requireWrapLabel(r.WrappingAlg, "wrapping_alg")
}

func (r DEKRewrapForMemberRequest) Validate() error {
	if err := r.ValidateWrappingAlg(); err != nil {
		return err
	}
	if _, err := requireBase64(r.WrappedForMeB64, "wrapped_for_me_b64"); err != nil {
		return err
	}
	if err := requirePEM(r.OtherPublicKey, "other_public_key"); err != nil {
		return err
	}
	if err := requireOptionalAccountUUID(r.OwnerAccountID, "owner_account_id"); err != nil {
		return err
	}
	if err := requireOptionalAccountUUID(r.OtherAccountID, "other_account_id"); err != nil {
		return err
	}
	// The two ids travel together or not at all. A peer id without an owner
	// has no pin set to live in, and an owner without a peer is enforcement
	// the caller asked for and then gave nothing to enforce against.
	if (r.OwnerAccountID == "") != (r.OtherAccountID == "") {
		return newValidationError(
			"owner_account_id",
			"must be sent together with other_account_id",
		)
	}
	if err := ValidateKeyRotationStatements(r.RotationStatements); err != nil {
		return err
	}
	if r.OtherAccountID == "" && r.EnrollmentEvidence != nil {
		return newValidationError("enrollment_evidence", "requires other_account_id")
	}
	if r.OtherAccountID == "" && r.EncryptionKeyEvidence != nil {
		return newValidationError("encryption_key_evidence", "requires other_account_id")
	}
	if err := validateGrantContext(r.GrantContext, "grant_context"); err != nil {
		return err
	}
	if err := validateKeyTransparencyEvidence(r.EnrollmentEvidence, "enrollment_evidence"); err != nil {
		return err
	}
	return validateKeyTransparencyEvidence(r.EncryptionKeyEvidence, "encryption_key_evidence")
}

type DEKRewrapForMemberResponseData struct {
	EncryptedForOtherB64 string `json:"encrypted_for_other_b64"`
	WrappingAlg          string `json:"wrapping_alg"`
	// PinEnforced is false when the request named no account, so the caller
	// can tell "the pin passed" from "no pin was consulted".
	PinEnforced bool `json:"pin_enforced"`
	// PinState is the peer's trust level after the wrap: tofu, verified, or
	// rotated. Absent when nothing was enforced. A refused wrap has no
	// response at all — `changed` arrives as peer_key_changed.
	PinState string `json:"pin_state,omitempty"`
}

// DEKUnwrapAndRewrapForManyRequest — the multi-recipient variant of
// DEKRewrapForMemberRequest. Unwraps my wrapped Group DEK once with the
// Keychain private key and re-wraps it to every recipient's encryption key. The
// raw Group DEK is unwrapped a single time and lives only briefly in Keeper
// memory; the response carries only the parallel list of new wraps.
//
// Usage: adminRotateDek — wrap the OLD Group DEK to each active member plus
// the org archive key in one round-trip, replacing the per-member
// unwrap→JS→wrap loop so the raw never enters the Extension JS heap.
//
// `recipients` carries account ids and therefore gets pin enforcement. The
// flat, unenforced `recipient_public_keys` list was removed in 0.0.58; a
// payload that still sends only it decodes to no recipients and is refused.
type DEKUnwrapAndRewrapForManyRequest struct {
	WrappedForMeB64 string               `json:"wrapped_for_me_b64"`
	WrappingAlg     string               `json:"wrapping_alg"` // the label of WrappedForMeB64
	SourceHandle    string               `json:"source_handle,omitempty"`
	Operation       string               `json:"operation,omitempty"`
	SourceKind      string               `json:"source_kind,omitempty"`
	Decision        *GroupRewrapDecision `json:"decision,omitempty"`
	// A recipient with no account_id is pin-exempt: this Keeper's own key, or
	// the one recipient marked org_archive (a resource, not an account).
	Recipients []DEKRewrapRecipient `json:"recipients"`
	// OwnerAccountID scopes the pins. Required as soon as any recipient
	// names an account.
	OwnerAccountID string `json:"owner_account_id,omitempty"`
	// GrantContext (0.0.58, optional) is the context of wrapped_for_me_b64;
	// every new wrap carries the same label.
	GrantContext *GrantContext `json:"grant_context,omitempty"`
	// NarrowToDecryptOnly (0.0.58, optional) wraps every recipient under the
	// decrypt-only label of the same org / group / version instead. It only
	// narrows: grant_context must name a legacy grant. The audit switch uses
	// it to retire legacy versions so they keep opening tokens but seal none.
	NarrowToDecryptOnly bool `json:"narrow_to_decrypt_only,omitempty"`
}

// OutputGrantContext is the context every new wrap carries.
func (r DEKUnwrapAndRewrapForManyRequest) OutputGrantContext() *GrantContext {
	if !r.NarrowToDecryptOnly || r.GrantContext == nil {
		return r.GrantContext
	}
	out := *r.GrantContext
	out.Policy = GrantPolicyDecryptOnlyV1
	return &out
}

// DEKRewrapRecipient is one wrap target. PublicKey is the account's signing
// key (PEM); AccountID names whose key it is meant to be, which is what makes
// the claim checkable. The DEK is wrapped to EncryptionPublicKey, which a
// peer's signing key has to vouch for with EncryptionKeySignature; both are
// ignored for this Keeper's own account. For the org archive key PublicKey is
// the wrap target itself.
type DEKRewrapRecipient struct {
	AccountID              string                   `json:"account_id,omitempty"`
	PublicKey              string                   `json:"public_key"`
	EncryptionPublicKey    string                   `json:"encryption_public_key,omitempty"`
	EncryptionKeySignature string                   `json:"encryption_key_signature,omitempty"`
	RotationStatements     []KeyRotationStatement   `json:"rotation_statements,omitempty"`
	EnrollmentEvidence     *KeyTransparencyEvidence `json:"enrollment_evidence,omitempty"`
	EncryptionKeyEvidence  *KeyTransparencyEvidence `json:"encryption_key_evidence,omitempty"`
	// OrgArchive marks the one recipient without an account that is the org
	// archive key (server-supplied, not checked by Keeper). Every other
	// recipient without an account must be this Keeper's own key.
	OrgArchive bool `json:"org_archive,omitempty"`
}

// DEKRewrapMaxRecipients caps one call. The org member ceiling is 30, plus the
// archive key and room to spare.
const DEKRewrapMaxRecipients = 64

// DEKRewrapMaxRequestBytes caps the raw payload of both wrap actions. Enforced
// by the dispatcher before the request is decoded, so an oversized chain never
// reaches the point where a Group DEK would be unwrapped.
const DEKRewrapMaxRequestBytes = 512 * 1024

// ValidateWrappingAlg checks the label next to the wrap to open.
func (r DEKUnwrapAndRewrapForManyRequest) ValidateWrappingAlg() error {
	return requireWrapLabel(r.WrappingAlg, "wrapping_alg")
}

func (r DEKUnwrapAndRewrapForManyRequest) Validate() error {
	if err := r.ValidateWrappingAlg(); err != nil {
		return err
	}
	if _, err := requireBase64(r.WrappedForMeB64, "wrapped_for_me_b64"); err != nil {
		return err
	}
	if r.SourceHandle != "" {
		if err := requireHandle(r.SourceHandle, "source_handle"); err != nil {
			return err
		}
	}
	if len(r.Recipients) == 0 {
		return newValidationError("recipients", "must not be empty")
	}
	if err := requireOptionalAccountUUID(r.OwnerAccountID, "owner_account_id"); err != nil {
		return err
	}
	if err := validateGrantContext(r.GrantContext, "grant_context"); err != nil {
		return err
	}
	if r.NarrowToDecryptOnly && (r.GrantContext == nil || r.GrantContext.Policy != GrantPolicyLegacy) {
		return newValidationError("narrow_to_decrypt_only", "requires a legacy grant_context")
	}
	return validateRewrapRecipients(r.Recipients, r.OwnerAccountID)
}

// validateRewrapRecipients checks a pin-carrying recipient list, shared by
// every wrap action that takes one.
func validateRewrapRecipients(recipients []DEKRewrapRecipient, ownerAccountID string) error {
	if len(recipients) > DEKRewrapMaxRecipients {
		return newValidationError("recipients", "must hold at most 64 recipients")
	}
	// One account may not appear twice. The response lists run parallel to the
	// request, so a repeated id would report two pin states for one peer, and
	// the second evaluation would judge the first one's freshly written pin
	// instead of the one the call started from. Either the caller built the
	// list wrong or something upstream is trying to get two different keys
	// accepted for one account in a single pass.
	seenAccounts := make(map[string]struct{}, len(recipients))
	archives := 0
	for _, recipient := range recipients {
		if recipient.OrgArchive {
			archives++
			if recipient.AccountID != "" || archives > 1 ||
				len(recipient.RotationStatements) > 0 || recipient.EnrollmentEvidence != nil || recipient.EncryptionKeyEvidence != nil ||
				recipient.EncryptionPublicKey != "" || recipient.EncryptionKeySignature != "" {
				return newValidationError("recipients.org_archive",
					"at most one recipient, with no account, chain, log evidence or encryption key")
			}
		}
		if recipient.AccountID == "" {
			continue
		}
		if _, dup := seenAccounts[recipient.AccountID]; dup {
			return newValidationError("recipients.account_id", "must not repeat an account")
		}
		seenAccounts[recipient.AccountID] = struct{}{}
	}
	for _, recipient := range recipients {
		if err := requirePEM(recipient.PublicKey, "recipients.public_key"); err != nil {
			return err
		}
		if err := requireOptionalAccountUUID(recipient.AccountID, "recipients.account_id"); err != nil {
			return err
		}
		// A pin lives in an owner's set, so naming a peer without naming the
		// owner asks for a record with nowhere to go.
		if recipient.AccountID != "" && ownerAccountID == "" {
			return newValidationError(
				"owner_account_id",
				"must be sent when a recipient names an account_id",
			)
		}
		if err := ValidateKeyRotationStatements(recipient.RotationStatements); err != nil {
			return err
		}
		if recipient.AccountID == "" && recipient.EnrollmentEvidence != nil {
			return newValidationError("recipients.enrollment_evidence", "requires account_id")
		}
		if recipient.AccountID == "" && recipient.EncryptionKeyEvidence != nil {
			return newValidationError("recipients.encryption_key_evidence", "requires account_id")
		}
		if err := validateKeyTransparencyEvidence(recipient.EnrollmentEvidence, "recipients.enrollment_evidence"); err != nil {
			return err
		}
		if err := validateKeyTransparencyEvidence(recipient.EncryptionKeyEvidence, "recipients.encryption_key_evidence"); err != nil {
			return err
		}
	}
	return nil
}

// DEKUnwrapAndRewrapForManyResponseData carries the new wraps in the same
// order as the request's recipients — the caller maps each entry back to its
// recipient by index.
type DEKUnwrapAndRewrapForManyResponseData struct {
	EncryptedForRecipientsB64 []string `json:"encrypted_for_recipients_b64"`
	// WrappingAlgs runs parallel to the wraps: each one's label, from the
	// key it was wrapped to.
	WrappingAlgs []string `json:"wrapping_algs"`
	// PinEnforced is true when at least one recipient named an account and
	// was therefore checked.
	PinEnforced bool `json:"pin_enforced"`
	// PinStates runs parallel to the wraps: tofu, verified, rotated, or
	// exempt for a recipient that named no account. Absent when nothing was
	// enforced.
	PinStates []string `json:"pin_states,omitempty"`
}
