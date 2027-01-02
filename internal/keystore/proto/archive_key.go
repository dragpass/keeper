// archive_key.go — per-org Archive / Recovery keypair payloads.
//
//   - archive_key_generate : generate an RSA archive keypair if none exists.
//     Idempotent — when an active key is already present, return only its meta.
//   - archive_key_status   : whether an active archive key exists + public key.
//
// The archive keypair is an org break-glass recovery key. Its private key lives
// only in the org_archive_private_key keychain slot and is never used for
// identity / login / recovery / request signing.
//
// publickey is an RSA public-key PEM string. fingerprint is
// hex(sha256(publickey PEM)) — the same identifier the server and Extension
// derive for the archive grant's recipient_key_fingerprint.

package proto

// ArchiveKeyGenerateRequest generates (or returns) the org's own archive key
// in org_archive_*:<org_id> when org_id is set (lv96). Without org_id it is
// the device-wide key, as before.
type ArchiveKeyGenerateRequest struct {
	OrgID string `json:"org_id,omitempty"`
}

func (r ArchiveKeyGenerateRequest) Validate() error { return validateArchiveOrgID(r.OrgID) }

type ArchiveKeyGenerateResponseData struct {
	PublicKey   string `json:"publickey"`   // RSA public key PEM
	Fingerprint string `json:"fingerprint"` // hex(sha256(public key PEM))
	// Scope is "org" for an org_id request; absent for the device-wide key,
	// so a client can tell a Keeper that ignored org_id.
	Scope string `json:"scope,omitempty"`
}

// ArchiveKeyStatusRequest reports the org's archive key when org_id is set:
// its own slot, else the device-wide one an org that never rotated on 0.0.58
// still uses. Without org_id it reports the device-wide slot, as before.
type ArchiveKeyStatusRequest struct {
	OrgID string `json:"org_id,omitempty"`
}

func (r ArchiveKeyStatusRequest) Validate() error { return validateArchiveOrgID(r.OrgID) }

type ArchiveKeyStatusResponseData struct {
	HasActive   bool   `json:"has_active"`
	PublicKey   string `json:"publickey,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	// Scope says which slot holds the active key: "org" or "device". Absent
	// when there is none. A Keeper older than 0.0.58 never sends it.
	Scope string `json:"scope,omitempty"`
	// StagingFingerprint is the staged key of a rotation not yet committed or
	// aborted, looked up the way commit would find it.
	StagingFingerprint string `json:"staging_fingerprint,omitempty"`
}

// Same-device org archive key rotation (staging-slot pattern). begin stages a
// new keypair, commit promotes it, abort discards it. Responses expose only
// public material.
//
// org_id (0.0.58, optional) scopes the stage and the committed key to one
// org, so rotating one org neither overwrites another org's stage nor wipes
// the key another org's grants are wrapped to. Without it the device-wide
// slots are used, as before.

type ArchiveKeyRotateBeginRequest struct {
	OrgID string `json:"org_id,omitempty"`
}

func (r ArchiveKeyRotateBeginRequest) Validate() error { return validateArchiveOrgID(r.OrgID) }

type ArchiveKeyRotateBeginResponseData struct {
	PublicKey   string `json:"publickey"`       // NEW (staged) RSA public key PEM
	Fingerprint string `json:"fingerprint"`     // hex(sha256(public key PEM))
	Scope       string `json:"scope,omitempty"` // "org" or "device": where the key was staged
}

// ArchiveKeyRotateCommitRequest promotes the org's stage. ExpectedFingerprint,
// when set, must equal the staged key's fingerprint, or nothing changes: a
// caller resuming a rotation names the key the server was given.
type ArchiveKeyRotateCommitRequest struct {
	OrgID               string `json:"org_id,omitempty"`
	ExpectedFingerprint string `json:"expected_fingerprint,omitempty"`
}

func (r ArchiveKeyRotateCommitRequest) Validate() error {
	if err := validateArchiveOrgID(r.OrgID); err != nil {
		return err
	}
	if r.ExpectedFingerprint != "" {
		return requireKeyFingerprint(r.ExpectedFingerprint, "expected_fingerprint")
	}
	return nil
}

type ArchiveKeyRotateCommitResponseData struct {
	Fingerprint string `json:"fingerprint"`     // promoted (now active) key fingerprint
	Scope       string `json:"scope,omitempty"` // "org" or "device": where the key is now active
}

type ArchiveKeyRotateAbortRequest struct {
	OrgID string `json:"org_id,omitempty"`
}

func (r ArchiveKeyRotateAbortRequest) Validate() error { return validateArchiveOrgID(r.OrgID) }

type ArchiveKeyRotateAbortResponseData struct {
	Aborted bool `json:"aborted"` // true if a staging key was discarded, false if none
}

// Per-account Archive / Recovery receiving keypair (dedicated slot, separate
// from the org archive keypair). Same idempotent generate / status contract as
// the org actions, but against the account slot: this is the key published to
// the server account directory (account_archive_keys) and the one that
// receives ownership-handoff grants and archive quorum Shamir shares. It
// survives the org-slot wipe performed by archive_key_split.

type AccountArchiveKeyGenerateRequest struct{}

func (r AccountArchiveKeyGenerateRequest) Validate() error { return nil }

type AccountArchiveKeyGenerateResponseData struct {
	PublicKey   string `json:"publickey"`   // RSA public key PEM
	Fingerprint string `json:"fingerprint"` // hex(sha256(public key PEM))
}

// ArchiveUnwrapAndRewrapRequest — break-glass re-grant composite.
//
// WrappedForArchiveB64: Base64 of an OLD Group DEK RSA-OAEP-wrapped to the org
//
//	archive public key (the org_owner_archive grant's encrypted_group_dek).
//
// RecipientPublicKey: the target member's signing public key PEM, the
//
//	re-grant recipient, whose signing key has to vouch for
//	RecipientEncryptionPublicKey with RecipientEncryptionKeySignature. The raw Group DEK is unwrapped with the archive
//	private key (org slot first; on decrypt failure the account archive slot
//	is tried, covering handoff-received grants wrapped to the account
//	directory key) and re-wrapped to that encryption key, or to
//	RecipientPublicKey itself for the two archive-key shapes below; the
//	response carries only the
//	new wrap.
//
// OwnerAccountID / RecipientAccountID / RotationStatements (0.0.56) name
// whose account key RecipientPublicKey is meant to be, as on
// dek_rewrap_for_member, and turn the peer key pin on. ArchiveRecipientAccountID
// instead names the registered account archive key authorized by a signed
// archive_handoff decision. Neither shape permits an unsigned external wrap.
type ArchiveUnwrapAndRewrapRequest struct {
	ToStagedArchiveKey        bool                 `json:"to_staged_archive_key,omitempty"`
	ArchiveRecipientAccountID string               `json:"archive_recipient_account_id,omitempty"`
	Decision                  *GroupRewrapDecision `json:"decision,omitempty"`
	// OrgID (0.0.58, optional) tries the org's own archive slot before the
	// device-wide one.
	OrgID                string `json:"org_id,omitempty"`
	WrappedForArchiveB64 string `json:"wrapped_for_archive_b64"`
	WrappingAlg          string `json:"wrapping_alg"` // the label of WrappedForArchiveB64
	RecipientPublicKey   string `json:"recipient_public_key"`
	// RecipientEncryptionPublicKey and RecipientEncryptionKeySignature go with
	// RecipientAccountID only: an archive key is one key.
	RecipientEncryptionPublicKey    string                   `json:"recipient_encryption_public_key,omitempty"`
	RecipientEncryptionKeySignature string                   `json:"recipient_encryption_key_signature,omitempty"`
	OwnerAccountID                  string                   `json:"owner_account_id,omitempty"`
	RecipientAccountID              string                   `json:"recipient_account_id,omitempty"`
	RotationStatements              []KeyRotationStatement   `json:"rotation_statements,omitempty"`
	EnrollmentEvidence              *KeyTransparencyEvidence `json:"enrollment_evidence,omitempty"`
	EncryptionKeyEvidence           *KeyTransparencyEvidence `json:"encryption_key_evidence,omitempty"`
	// GrantContext (0.0.58, optional) is the context of the archive grant; the
	// re-grant carries the same label.
	GrantContext *GrantContext `json:"grant_context,omitempty"`
}

// ValidateWrappingAlg checks the label next to the wrap to open.
func (r ArchiveUnwrapAndRewrapRequest) ValidateWrappingAlg() error {
	return requireWrapLabel(r.WrappingAlg, "wrapping_alg")
}

func (r ArchiveUnwrapAndRewrapRequest) Validate() error {
	if err := r.ValidateWrappingAlg(); err != nil {
		return err
	}
	if err := validateArchiveOrgID(r.OrgID); err != nil {
		return err
	}
	if err := validateGrantContext(r.GrantContext, "grant_context"); err != nil {
		return err
	}
	if _, err := requireBase64(r.WrappedForArchiveB64, "wrapped_for_archive_b64"); err != nil {
		return err
	}
	if err := requirePEM(r.RecipientPublicKey, "recipient_public_key"); err != nil {
		return err
	}
	if err := requireOptionalAccountUUID(r.OwnerAccountID, "owner_account_id"); err != nil {
		return err
	}
	if err := requireOptionalAccountUUID(r.RecipientAccountID, "recipient_account_id"); err != nil {
		return err
	}
	if err := requireOptionalAccountUUID(r.ArchiveRecipientAccountID, "archive_recipient_account_id"); err != nil {
		return err
	}
	if (r.RecipientAccountID != "" && r.ArchiveRecipientAccountID != "") || (r.ToStagedArchiveKey && (r.RecipientAccountID != "" || r.ArchiveRecipientAccountID != "")) {
		return newValidationError("archive_recipient_account_id", "choose one recipient key purpose")
	}
	if (r.OwnerAccountID == "") != (r.RecipientAccountID == "" && r.ArchiveRecipientAccountID == "" && !r.ToStagedArchiveKey) {
		return newValidationError("owner_account_id", "must be sent together with recipient_account_id")
	}
	if r.RecipientAccountID == "" && len(r.RotationStatements) > 0 {
		return newValidationError("rotation_statements", "must name the recipient account")
	}
	if r.RecipientAccountID == "" && (r.RecipientEncryptionPublicKey != "" || r.RecipientEncryptionKeySignature != "") {
		return newValidationError("recipient_encryption_public_key", "must name the recipient account")
	}
	if r.RecipientAccountID == "" && r.EnrollmentEvidence != nil {
		return newValidationError("enrollment_evidence", "must name the recipient account")
	}
	if r.RecipientAccountID == "" && r.EncryptionKeyEvidence != nil {
		return newValidationError("encryption_key_evidence", "must name the recipient account")
	}
	if err := ValidateKeyRotationStatements(r.RotationStatements); err != nil {
		return err
	}
	if err := validateKeyTransparencyEvidence(r.EnrollmentEvidence, "enrollment_evidence"); err != nil {
		return err
	}
	return validateKeyTransparencyEvidence(r.EncryptionKeyEvidence, "encryption_key_evidence")
}

type ArchiveUnwrapAndRewrapResponseData struct {
	EncryptedForOtherB64 string `json:"encrypted_for_other_b64"`
	WrappingAlg          string `json:"wrapping_alg"`
}

// validateArchiveOrgID accepts an absent org id (the device-wide slots) and
// otherwise requires the lowercase UUID the slot name is built from.
func validateArchiveOrgID(orgID string) error {
	if orgID == "" {
		return nil
	}
	return requireMessageUUID(orgID, "org_id")
}
