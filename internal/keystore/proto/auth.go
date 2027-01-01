package proto

type AuthSignupPrepareRequest struct {
	Alias       string `json:"alias"`
	Password    string `json:"password,omitempty"`
	RecoveryKey string `json:"recovery_key"`
}

func (r AuthSignupPrepareRequest) Validate() error {
	if err := requireString(r.Alias, "alias"); err != nil {
		return err
	}
	return requireString(r.RecoveryKey, "recovery_key")
}

type AuthSignupPrepareResponseData struct {
	AccountID             string `json:"account_id"`
	EnrollmentSignature   string `json:"enrollment_signature"`
	PasswordWrappedDEKB64 string `json:"password_wrapped_dek_b64"`
	DeviceWrappedDEKB64   string `json:"device_wrapped_dek_b64"`
	RecoveryAuthSeed      string `json:"recovery_auth_seed"`
	RecoveryWrappedKeeper string `json:"recovery_wrapped_keeper"`
	RecoveryKeyVersion    uint   `json:"recovery_key_version"`
	Signature             string `json:"signature"`
	PublicKey             string `json:"publickey"`
	// EncryptionPublicKey is the account's wrap target (PEM).
	// EncryptionKeySignature is the signing key's statement for it
	// (AccountEncryptionKeyCanonical).
	EncryptionPublicKey    string `json:"encryption_public_key"`
	EncryptionKeySignature string `json:"encryption_key_signature"`
	EncryptionKeyAlg       string `json:"encryption_key_alg"`
}

// AuthSignupAbortRequest names the staged signup public key (PEM, as the
// prepare returned it) to drop after the server refused the signup.
type AuthSignupAbortRequest struct {
	PublicKey string `json:"publickey"`
}

func (r AuthSignupAbortRequest) Validate() error {
	return requireString(r.PublicKey, "publickey")
}

type AuthSignupAbortResponseData struct {
	Discarded bool `json:"discarded"`
}

type AuthRecoveryReissuePrepareRequest struct {
	Alias       string `json:"alias"`
	RecoveryKey string `json:"recovery_key"`
}

func (r AuthRecoveryReissuePrepareRequest) Validate() error {
	if err := requireString(r.Alias, "alias"); err != nil {
		return err
	}
	return requireString(r.RecoveryKey, "recovery_key")
}

type AuthRecoveryReissuePrepareResponseData struct {
	RecoveryAuthSeed      string `json:"recovery_auth_seed"`
	RecoveryWrappedKeeper string `json:"recovery_wrapped_keeper"`
	RecoveryKeyVersion    uint   `json:"recovery_key_version"`
	// KeyProofSignature signs RecoveryKeyReissueCanonical with the wrapped
	// key; the server stores the RK24 only if it verifies against the
	// account's current public key.
	KeyProofSignature string `json:"key_proof_signature"`
}

type AuthRecoveryBeginRequest struct {
	Alias       string `json:"alias"`
	RecoveryKey string `json:"recovery_key"`
}

func (r AuthRecoveryBeginRequest) Validate() error {
	if err := requireString(r.Alias, "alias"); err != nil {
		return err
	}
	return requireString(r.RecoveryKey, "recovery_key")
}

type AuthRecoveryBeginResponseData struct {
	RecoveryAuthSeed    string `json:"recovery_auth_seed"`
	EnteredKeyHandle    string `json:"entered_recovery_key_handle"`
	EnteredKeyExpiresAt int64  `json:"entered_recovery_key_expires_at_ms"`
}

type AuthRecoveryPrepareRequest struct {
	Alias              string `json:"alias"`
	EnteredKeyHandle   string `json:"entered_recovery_key_handle"`
	ChallengeToken     string `json:"challenge_token"`
	Signature          string `json:"signature"`
	WrappedKeeperB64   string `json:"wrapped_keeper_b64"`
	RecoveryKeyVersion int    `json:"recovery_key_version"`
	ServerKeyVersion   uint   `json:"server_key_version,omitempty"`
	NewRecoveryKey     string `json:"new_recovery_key"`
	// AccountID and RotatedAt feed the rotation statement this composite
	// produces. The recovery handle is not on this surface: the composite
	// opens its own session and uses that handle, so there is nothing for the
	// caller to pass or to get wrong.
	AccountID string `json:"account_id"`
	RotatedAt int64  `json:"rotated_at"`
}

func (r AuthRecoveryPrepareRequest) Validate() error {
	if err := requireString(r.Alias, "alias"); err != nil {
		return err
	}
	if err := requireHandle(r.EnteredKeyHandle, "entered_recovery_key_handle"); err != nil {
		return err
	}
	if err := requireString(r.ChallengeToken, "challenge_token"); err != nil {
		return err
	}
	if err := requireString(r.Signature, "signature"); err != nil {
		return err
	}
	if _, err := requireBase64(r.WrappedKeeperB64, "wrapped_keeper_b64"); err != nil {
		return err
	}
	if err := requireString(r.NewRecoveryKey, "new_recovery_key"); err != nil {
		return err
	}
	if err := requireMessageUUID(r.AccountID, "account_id"); err != nil {
		return err
	}
	if err := requireRotatedAt(r.RotatedAt, "rotated_at"); err != nil {
		return err
	}
	return requirePositiveVersion(r.RecoveryKeyVersion, "recovery_key_version")
}

type AuthRecoveryPrepareResponseData struct {
	OldChallengeSignature  string `json:"old_challenge_signature"`
	RecoveryHandle         string `json:"recovery_handle"`
	RecoveryExpiresAt      int64  `json:"recovery_expires_at_ms"`
	NewPublicKey           string `json:"new_publickey"`
	NewEncryptionPublicKey string `json:"new_encryption_public_key"`
	// NewEncryptionKeySignature is the new signing key's statement for the
	// new encryption key.
	NewEncryptionKeySignature string `json:"new_encryption_key_signature"`
	NewEncryptionKeyAlg       string `json:"new_encryption_key_alg"`
	NewRecoveryAuthSeed       string `json:"new_recovery_auth_seed"`
	NewWrappedKeeper          string `json:"new_recovery_wrapped_keeper"`
	NewRecoveryKeyVersion     uint   `json:"new_recovery_key_version"`
	// RotationStatement is passed straight through from the keypair step, so
	// the app-first recovery can post it to the server's complete call.
	RotationStatement KeyRotationStatement `json:"rotation_statement"`
}

type AuthRecoveryAbortRequest struct {
	NewPublicKey string `json:"new_public_key"`
}

func (r AuthRecoveryAbortRequest) Validate() error {
	return requirePEM(r.NewPublicKey, "new_public_key")
}

type AuthRecoveryAbortResponseData struct {
	Discarded bool `json:"discarded"`
}

// OrgEmergencySeedDeriveRequest carries the organization emergency recovery
// code the owner typed into the App. The code is request-only: nothing in
// Keeper stores it or the seed.
type OrgEmergencySeedDeriveRequest struct {
	OrgID string `json:"org_id"`
	Code  string `json:"code"`
}

func (r OrgEmergencySeedDeriveRequest) Validate() error {
	if err := requireMessageUUID(r.OrgID, "org_id"); err != nil {
		return err
	}
	return requireString(r.Code, "code")
}

// OrgEmergencySeedDeriveResponseData is the Base64 seed the App sends to the
// server, which keeps only its Argon2id hash.
type OrgEmergencySeedDeriveResponseData struct {
	Seed string `json:"seed"`
}
