// recovery_models.go — Recovery flow payloads.
// RecoverySign / RecoverySessionOpen / RecoverySessionClose request/response,
// and the keypair step's output the recovery composite returns.

package proto

// RecoverySignRequest asks the Keeper to sign the challenge_token with the
// old Keeper private key during the Recovery flow.
//
// Takes a `recovery_handle` instead of the PEM. The handle is issued in
// advance via `recovery_session_open` and points at a PEM held inside
// Keeper memguard. The PEM does not live in the Extension JS heap and is
// not passed as IPC payload.
//
// The signature field is the server's signature over challenge_token; the
// Keeper verifies it with the server public key to confirm "this
// challenge_token was actually issued by the server" (replay/spoof
// guard). recovery_session_open already verifies the challenge, so this
// is technically redundant — but it preserves per-action origin
// verification and blocks scenarios where a handle is reused for a
// different challenge.
type RecoverySignRequest struct {
	ChallengeToken   string `json:"challenge_token"`
	Signature        string `json:"signature"`                    // server signature over challenge_token
	RecoveryHandle   string `json:"recovery_handle"`              // result of recovery_session_open
	ServerKeyVersion uint   `json:"server_key_version,omitempty"` // falls back to active when 0
}

func (r RecoverySignRequest) Validate() error {
	if err := requireString(r.ChallengeToken, "challenge_token"); err != nil {
		return err
	}
	if err := requireString(r.Signature, "signature"); err != nil {
		return err
	}
	return requireHandle(r.RecoveryHandle, "recovery_handle")
}

type RecoverySignResponseData struct {
	Signature string `json:"signature"` // signature over challenge_token by the old private key (Base64)
}

// GenerateKeypairWithRecoveryWrapResponseData is the recovery keypair step's
// output: new account keys whose private halves are wrapped with the RK24 wrap
// key as one recovery bundle, plus the rotation statement whose OLD half the
// recovery handle signed.
type GenerateKeypairWithRecoveryWrapResponseData struct {
	PublicKey              string `json:"publickey"`
	EncryptionPublicKey    string `json:"encryption_public_key"`
	EncryptionKeySignature string `json:"encryption_key_signature"`
	WrappedKeeper          string `json:"wrapped_keeper"` // recovery bundle AES-GCM-wrapped with wrap_key (Base64: iv || ciphertext)
	// RotationStatement has the same shape the voluntary rotation produces,
	// with reason fixed to `recovery`. The Extension sends it on to the
	// server's recovery complete, which refuses the recovery without it.
	RotationStatement KeyRotationStatement `json:"rotation_statement"`
}

// ────────────────────────────────────────────────────────────────────────
// Recovery bundle opaque handle
//
// Closes the surface where the old account private keys would otherwise
// live as strings in the Extension JS heap during Recovery.
// The Keeper takes wrappedKeeper + wrap_key, unwraps internally → keeps in
// memguard → issues a handle. Subsequent recoverysign /
// dek_rewrap_with_old_key_to_self use the bundle's signing and encryption
// key via the handle.
// ────────────────────────────────────────────────────────────────────────

// RecoverySessionOpenRequest — the Extension sends both the wrap_key it
// derived via the RK24 wrap path and the server response's wrappedKeeper
// (Base64 IV||ciphertext). challenge_token + server signature verify the
// Recovery context.
type RecoverySessionOpenRequest struct {
	ChallengeToken   string `json:"challenge_token"`
	Signature        string `json:"signature"`
	WrappedKeeperB64 string `json:"wrapped_keeper_b64"`
	WrapKeyB64       string `json:"wrap_key_b64"`
	ServerKeyVersion uint   `json:"server_key_version,omitempty"` // falls back to active when 0
}

func (r RecoverySessionOpenRequest) Validate() error {
	if err := requireString(r.ChallengeToken, "challenge_token"); err != nil {
		return err
	}
	if err := requireString(r.Signature, "signature"); err != nil {
		return err
	}
	if _, err := requireBase64(r.WrappedKeeperB64, "wrapped_keeper_b64"); err != nil {
		return err
	}
	// wrap_key is the Base64 of a 32B AES-GCM raw key.
	_, err := requireBase64Len(r.WrapKeyB64, "wrap_key_b64", 32)
	return err
}

type RecoverySessionOpenResponseData struct {
	RecoveryHandle string `json:"recovery_handle"`
	ExpiresAtMs    int64  `json:"expires_at_ms"`
}

type RecoverySessionCloseRequest struct {
	RecoveryHandle string `json:"recovery_handle"`
}

func (r RecoverySessionCloseRequest) Validate() error {
	return requireHandle(r.RecoveryHandle, "recovery_handle")
}

type RecoverySessionCloseResponseData struct{}
