// group_session_models.go — Group DEK opaque handle payload.

package proto

// ────────────────────────────────────────────────────────────────────────
// Group DEK opaque handle
//
// To keep the raw Group DEK Base64 out of the Extension JS heap, Keeper holds
// it inside a memguard.LockedBuffer and exposes only a 32B random handle ID
// (Base64). All subsequent aes_* actions take GroupHandle instead of
// GroupDEKB64.
// ────────────────────────────────────────────────────────────────────────

// GroupSessionOpenRequest unwraps a wrapped Group DEK with the Keychain
// private key and registers it in the store. The raw value is not returned
// in the response — only the handle ID.
type GroupSessionOpenRequest struct {
	EncryptedGroupDEK string `json:"encrypted_group_dek"`
	// WrappingAlg is the label of EncryptedGroupDEK.
	WrappingAlg string `json:"wrapping_alg"`
	// OrgID (0.0.58, optional) names the org whose grant this is. Keeper cannot
	// check it against the wrapped DEK. With GrantContext it must equal the
	// context's org; without one nothing reads it, and it is accepted so the
	// App's open request keeps its shape.
	OrgID string `json:"org_id,omitempty"`
	// GrantContext (0.0.58, optional) names the version this grant belongs to
	// and the policy it was wrapped under; absent is legacy (empty OAEP label).
	// The handle keeps the policy for its life: an audit-only handle refuses
	// the AAD-free drag actions and serves only the audit actions.
	GrantContext *GrantContext `json:"grant_context,omitempty"`
}

// ValidateWrappingAlg checks the label next to the wrap to open.
func (r GroupSessionOpenRequest) ValidateWrappingAlg() error {
	return requireWrapLabel(r.WrappingAlg, "wrapping_alg")
}

func (r GroupSessionOpenRequest) Validate() error {
	if err := r.ValidateWrappingAlg(); err != nil {
		return err
	}
	if _, err := requireBase64(r.EncryptedGroupDEK, "encrypted_group_dek"); err != nil {
		return err
	}
	if err := validateOptionalOrgID(r.OrgID, "org_id"); err != nil {
		return err
	}
	if err := validateGrantContext(r.GrantContext, "grant_context"); err != nil {
		return err
	}
	if r.GrantContext != nil && r.OrgID != "" && r.OrgID != r.GrantContext.OrgID {
		return newValidationError("org_id", "must equal grant_context.org_id")
	}
	return nil
}

func validateOptionalOrgID(orgID, field string) error {
	if orgID == "" {
		return nil
	}
	return requireMessageUUID(orgID, field)
}

type GroupSessionOpenResponseData struct {
	// GroupHandle is a 32B random value (Base64). The Extension echoes it
	// verbatim on subsequent aes_* actions.
	GroupHandle string `json:"group_handle"`
	// ExpiresAtMs is in Unix milliseconds. Exposed (best-effort) so the
	// Extension can call close before expiry. The Keeper reaper still
	// guarantees cleanup after expiry.
	ExpiresAtMs int64 `json:"expires_at_ms"`
}

// GroupSessionCloseRequest explicitly disposes of a handle. Idempotent.
type GroupSessionCloseRequest struct {
	GroupHandle string `json:"group_handle"`
}

func (r GroupSessionCloseRequest) Validate() error {
	return requireHandle(r.GroupHandle, "group_handle")
}

type GroupSessionCloseResponseData struct{}
