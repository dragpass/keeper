// peer_key_chain_evaluate.go — the wrap-free trust evaluation payloads
// (account key trust v1).
//
// Same inputs as a wrap minus the ciphertext: an owner, a peer, the public key
// the server is serving right now, and the chain that claims to explain it.
// The response is the state machine's verdict and nothing else — no key
// material, no wrap output, only a fingerprint (a hash of public material), a
// state word, and a boolean.
//
// Contract: docs/protocol.md "Peer account key pins (account key trust v1)".

package proto

// PeerKeyChainEvaluateRequest asks the Keeper to judge a peer's current key
// against the pin, without wrapping anything to it.
//
// `public_key` is the PEM exactly as the server served it. The Keeper hashes
// those bytes itself rather than taking a fingerprint from the caller, for the
// same reason peer_key_pin_verify does: a fingerprint the caller supplies is a
// fingerprint the caller chose.
type PeerKeyChainEvaluateRequest struct {
	RequireTransparency bool                     `json:"require_transparency,omitempty"`
	OwnerAccountID      string                   `json:"owner_account_id"`
	AccountID           string                   `json:"account_id"`
	PublicKey           string                   `json:"public_key"`
	RotationStatements  []KeyRotationStatement   `json:"rotation_statements,omitempty"`
	EnrollmentEvidence  *KeyTransparencyEvidence `json:"enrollment_evidence,omitempty"`
	// EncryptionKeyEvidence is the log proof of the statement below and goes
	// with it only.
	EncryptionKeyEvidence *KeyTransparencyEvidence `json:"encryption_key_evidence,omitempty"`

	// The peer's encryption key (PEM) and the signing key's statement for it
	// (Base64), both or neither. With them the evaluation also judges the
	// encryption key, as a wrap does.
	EncryptionPublicKey    string `json:"encryption_public_key,omitempty"`
	EncryptionKeySignature string `json:"encryption_key_signature,omitempty"`
}

func (r PeerKeyChainEvaluateRequest) Validate() error {
	if err := requireMessageUUID(r.OwnerAccountID, "owner_account_id"); err != nil {
		return err
	}
	if err := requireMessageUUID(r.AccountID, "account_id"); err != nil {
		return err
	}
	if err := requirePEM(r.PublicKey, "public_key"); err != nil {
		return err
	}
	// Only their presence is checked: a key or a signature that does not parse
	// is a statement that fails, as in a wrap.
	if r.EncryptionPublicKey == "" && r.EncryptionKeySignature != "" {
		return newValidationError("encryption_public_key", "is required with encryption_key_signature")
	}
	if r.EncryptionPublicKey != "" && r.EncryptionKeySignature == "" {
		return newValidationError("encryption_key_signature", "is required with encryption_public_key")
	}
	if r.EncryptionPublicKey == "" && r.EncryptionKeyEvidence != nil {
		return newValidationError("encryption_key_evidence", "requires encryption_public_key")
	}
	if err := ValidateKeyRotationStatements(r.RotationStatements); err != nil {
		return err
	}
	if err := validateKeyTransparencyEvidence(r.EnrollmentEvidence, "enrollment_evidence"); err != nil {
		return err
	}
	return validateKeyTransparencyEvidence(r.EncryptionKeyEvidence, "encryption_key_evidence")
}

// PeerKeyChainEvaluateResponseData is the verdict.
//
// In the default evaluation it is returned on the success envelope even when `state` is `changed`,
// because the action succeeded at what it was asked to do: report what the
// Keeper thinks of this key. `changed` is a verdict, not a failed evaluation,
// and the caller of this action is precisely the code that wants to tell the
// four states apart. The wrap actions keep the refusal envelope, since there
// the verdict decides whether output exists at all.
type PeerKeyChainEvaluateResponseData struct {
	// Set only for a successful evaluation that required enrollment ancestry.
	TransparencyVerified bool `json:"transparency_verified,omitempty"`
	// State is `tofu`, `verified`, `rotated`, or `changed`.
	State string `json:"state"`
	// Fingerprint is what the Keeper computed from the supplied PEM, never a
	// value the caller sent.
	Fingerprint string `json:"fingerprint"`
	// EncryptionKeyFingerprint is the fingerprint of the account's encryption
	// key, set only when the request asked for it and the signing key judged
	// here vouches for it. For this Keeper's own account it is the key in its
	// keychain.
	EncryptionKeyFingerprint string `json:"encryption_key_fingerprint,omitempty"`
	// Advanced reports whether the stored pin moved: a pin created where
	// there was none, or an existing one carried to a new fingerprint by a
	// valid chain. False when the key was already the pinned one (only
	// last_seen_at moved) and false on every refusal.
	Advanced bool `json:"advanced"`
	// PinnedFingerprint rides along on `changed` only, so the caller can put
	// the two side by side the way the peer_key_changed refusal does. Empty
	// otherwise.
	PinnedFingerprint string `json:"pinned_fingerprint,omitempty"`
}
