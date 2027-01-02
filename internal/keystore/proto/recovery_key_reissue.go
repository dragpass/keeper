// recovery_key_reissue.go — the server-signed request for a new recovery key
// (RK24), the statement the account key signs over the result, the two App
// actions of the password confirmation and the messages of its terminal
// command. docs/protocol.md, "Recovery key re-issue".

package proto

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
)

// RecoveryKeyReissueRequestDomain begins every request of this kind, in any
// version. Every other action refuses a token that begins with it.
const RecoveryKeyReissueRequestDomain = "dragpass.recoverykeyreissuerequest|"

// RecoveryKeyReissueRequestPrefix is the one version this Keeper accepts.
const RecoveryKeyReissueRequestPrefix = RecoveryKeyReissueRequestDomain + "1|"

// The bases of a re-issue: what stands for the person.
const (
	RecoveryKeyReissueBasisRecoveryKey = "recovery_key"
	RecoveryKeyReissueBasisPassword    = "password"
)

// RecoveryKeyReissueRequestMaxLifetimeSeconds bounds expires - issued. The
// person saves the new key inside it.
const RecoveryKeyReissueRequestMaxLifetimeSeconds = 900

const recoveryKeyReissueFieldCount = 10

// recoveryKeyReissueAbsent stands for a field the basis does not have.
const recoveryKeyReissueAbsent = "-"

// passwordWrappedDEKLen is salt(16) || iv(12) || AES-GCM(32B DEK) || tag(16).
const passwordWrappedDEKLen = 16 + 12 + 32 + 16

// RecoveryKeyReissueRequest is one parsed request. Its values are in the fixed
// forms ParseRecoveryKeyReissueRequest checks; they are trusted only once the
// server signature over the token is verified.
type RecoveryKeyReissueRequest struct {
	ChallengeID           string
	Basis                 string
	AccountID             string
	AccountKeyFingerprint string
	// BundleKeyFingerprint names the signing key that was active when the
	// stored bundle was made. After an account key rotation it is a former
	// key. "-" for the password basis.
	BundleKeyFingerprint string
	// WrappedKeyHash names the stored bundle the new one replaces.
	WrappedKeyHash string
	// RecoveryKeyVersion is the stored bundle's, 0 for the password basis.
	RecoveryKeyVersion uint
	// PasswordWrapHash names the password-wrapped personal DEK. "-" for the
	// recovery key basis.
	PasswordWrapHash string
	IssuedAt         int64
	ExpiresAt        int64
}

// BundleHoldsTheActiveKeys is false after an account key rotation: the stored
// bundle then holds the keys from before it.
func (r RecoveryKeyReissueRequest) BundleHoldsTheActiveKeys() bool {
	return r.BundleKeyFingerprint == r.AccountKeyFingerprint
}

// ParseRecoveryKeyReissueRequest decodes the exact bytes the server signs and
// applies the rules of the basis to every field. It checks no time against a
// clock and no signature.
func ParseRecoveryKeyReissueRequest(token string) (RecoveryKeyReissueRequest, error) {
	body, ok := strings.CutPrefix(token, RecoveryKeyReissueRequestPrefix)
	if !ok {
		return RecoveryKeyReissueRequest{}, newValidationError("challenge_token", "is not a recovery key re-issue request of version 1")
	}
	fields := strings.Split(body, "|")
	if len(fields) != recoveryKeyReissueFieldCount {
		return RecoveryKeyReissueRequest{}, newValidationError("challenge_token", "has the wrong number of fields")
	}
	issued, err := requestTime(fields[8], "issued")
	if err != nil {
		return RecoveryKeyReissueRequest{}, err
	}
	expires, err := requestTime(fields[9], "expires")
	if err != nil {
		return RecoveryKeyReissueRequest{}, err
	}
	r := RecoveryKeyReissueRequest{
		ChallengeID: fields[0], Basis: fields[1], AccountID: fields[2], AccountKeyFingerprint: fields[3],
		BundleKeyFingerprint: fields[4], WrappedKeyHash: fields[5], PasswordWrapHash: fields[7],
		IssuedAt: issued, ExpiresAt: expires,
	}
	if err := r.validate(); err != nil {
		return RecoveryKeyReissueRequest{}, err
	}
	if r.Basis == RecoveryKeyReissueBasisRecoveryKey {
		if r.RecoveryKeyVersion, err = requestRecoveryKeyVersion(fields[6]); err != nil {
			return RecoveryKeyReissueRequest{}, err
		}
	} else if fields[6] != recoveryKeyReissueAbsent {
		return RecoveryKeyReissueRequest{}, newValidationError("recovery key version", "must be absent for this basis")
	}
	return r, nil
}

func (r RecoveryKeyReissueRequest) validate() error {
	if err := requireMessageUUID(r.ChallengeID, "challenge id"); err != nil {
		return err
	}
	if err := requireMessageUUID(r.AccountID, "account id"); err != nil {
		return err
	}
	if err := requireMessageDigest(r.AccountKeyFingerprint, "account key fingerprint"); err != nil {
		return err
	}
	if err := requireMessageDigest(r.WrappedKeyHash, "wrapped key hash"); err != nil {
		return err
	}
	if r.ExpiresAt <= r.IssuedAt || r.ExpiresAt-r.IssuedAt > RecoveryKeyReissueRequestMaxLifetimeSeconds {
		return newValidationError("expires", "is outside the lifetime of a request")
	}
	switch r.Basis {
	case RecoveryKeyReissueBasisRecoveryKey:
		if r.PasswordWrapHash != recoveryKeyReissueAbsent {
			return newValidationError("password wrap hash", "must be absent for this basis")
		}
		return requireMessageDigest(r.BundleKeyFingerprint, "bundle key fingerprint")
	case RecoveryKeyReissueBasisPassword:
		if r.BundleKeyFingerprint != recoveryKeyReissueAbsent {
			return newValidationError("bundle key fingerprint", "must be absent for this basis")
		}
		return requireMessageDigest(r.PasswordWrapHash, "password wrap hash")
	default:
		return newValidationError("basis", "is unknown")
	}
}

func requestRecoveryKeyVersion(value string) (uint, error) {
	n, err := strconv.ParseUint(value, 10, 31)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != value {
		return 0, newValidationError("recovery key version", "must be a positive decimal number")
	}
	return uint(n), nil
}

// RecoveryWrappedKeeperHash is lowercase hex(sha256) over the Base64 text of
// recovery_wrapped_keeper as the server stores it.
func RecoveryWrappedKeeperHash(wrappedKeeperB64 string) string {
	sum := sha256.Sum256([]byte(wrappedKeeperB64))
	return hex.EncodeToString(sum[:])
}

// PasswordWrapHash is lowercase hex(sha256) over the 76 raw bytes of a
// password-wrapped personal DEK, the digest PersonalDEKBindingProof uses. It
// accepts only the one Base64 form of those bytes.
func PasswordWrapHash(encryptedDEKB64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(encryptedDEKB64)
	if err != nil || len(raw) != passwordWrappedDEKLen || base64.StdEncoding.EncodeToString(raw) != encryptedDEKB64 {
		return "", newValidationError("encrypted_dek_b64", "must be the standard Base64 of a password-wrapped DEK")
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// RecoveryKeyReissueCanonical is what auth_recovery_reissue_prepare signs with
// the account key it wraps. ariadne builds the same string and verifies the
// signature against the account's current public key, so an RK24 that wraps
// any other key is refused. It names the request and the bundle that is
// replaced, so a statement cannot answer another request.
func RecoveryKeyReissueCanonical(request RecoveryKeyReissueRequest, version uint, authSeed, wrappedKeeper string) string {
	seed := sha256.Sum256([]byte(authSeed))
	return strings.Join([]string{
		"dragpass.recoverykeyreissue", "2", request.ChallengeID, request.Basis, strconv.FormatUint(uint64(version), 10),
		hex.EncodeToString(seed[:]), RecoveryWrappedKeeperHash(wrappedKeeper), request.WrappedKeyHash,
	}, "|")
}

// AuthRecoveryReissuePrepareRequest answers one server-signed request. The
// salt of both keys is the alias of this device's signed-in account, so there
// is no alias field.
type AuthRecoveryReissuePrepareRequest struct {
	ChallengeToken   string `json:"challenge_token"`
	Signature        string `json:"signature"`                    // server signature over challenge_token
	ServerKeyVersion uint   `json:"server_key_version,omitempty"` // falls back to active when 0
	NewRecoveryKey   string `json:"new_recovery_key"`             // secret in REQUEST only
	// CurrentRecoveryKey (secret in REQUEST only) and WrappedKeeperB64, the
	// account's recovery_wrapped_keeper exactly as the server stores it,
	// belong to the recovery key basis only.
	CurrentRecoveryKey string `json:"current_recovery_key,omitempty"`
	WrappedKeeperB64   string `json:"wrapped_keeper_b64,omitempty"`
}

func (r AuthRecoveryReissuePrepareRequest) Validate() error {
	request, err := ParseRecoveryKeyReissueRequest(r.ChallengeToken)
	if err != nil {
		return err
	}
	if err := requireString(r.Signature, "signature"); err != nil {
		return err
	}
	if err := requireString(r.NewRecoveryKey, "new_recovery_key"); err != nil {
		return err
	}
	if request.Basis == RecoveryKeyReissueBasisPassword {
		if r.CurrentRecoveryKey != "" {
			return newValidationError("current_recovery_key", "must be absent for this basis")
		}
		if r.WrappedKeeperB64 != "" {
			return newValidationError("wrapped_keeper_b64", "must be absent for this basis")
		}
		return nil
	}
	if err := requireString(r.CurrentRecoveryKey, "current_recovery_key"); err != nil {
		return err
	}
	return requireString(r.WrappedKeeperB64, "wrapped_keeper_b64")
}

type AuthRecoveryReissuePrepareResponseData struct {
	RecoveryAuthSeed      string `json:"recovery_auth_seed"`
	RecoveryWrappedKeeper string `json:"recovery_wrapped_keeper"`
	RecoveryKeyVersion    uint   `json:"recovery_key_version"`
	// KeyProofSignature signs RecoveryKeyReissueCanonical with the wrapped
	// key; the server stores the RK24 only if it verifies against the
	// account's current public key.
	KeyProofSignature string `json:"key_proof_signature"`
	// CurrentRecoveryAuthSeed is the verifier seed of the RK24 that opened
	// the stored bundle, for the server's own check. Recovery key basis only.
	CurrentRecoveryAuthSeed string `json:"current_recovery_auth_seed,omitempty"`
}

// RecoveryReissueConfirmationOpenRequest hands Keeper a request of the
// password basis and the password wrap it names, for the terminal command.
type RecoveryReissueConfirmationOpenRequest struct {
	ChallengeToken   string `json:"challenge_token"`
	Signature        string `json:"signature"`                    // server signature over challenge_token
	ServerKeyVersion uint   `json:"server_key_version,omitempty"` // falls back to active when 0
	EncryptedDEKB64  string `json:"encrypted_dek_b64"`            // salt(16) || iv(12) || ct+tag(48)
}

func (r RecoveryReissueConfirmationOpenRequest) Validate() error {
	request, err := ParseRecoveryKeyReissueRequest(r.ChallengeToken)
	if err != nil {
		return err
	}
	if request.Basis != RecoveryKeyReissueBasisPassword {
		return newValidationError("basis", "must be password for a confirmation")
	}
	if err := requireString(r.Signature, "signature"); err != nil {
		return err
	}
	hash, err := PasswordWrapHash(r.EncryptedDEKB64)
	if err != nil {
		return err
	}
	if hash != request.PasswordWrapHash {
		return newValidationError("encrypted_dek_b64", "is not the password wrap the request names")
	}
	return nil
}

type RecoveryReissueConfirmationOpenResponseData struct {
	ExpiresAtMs int64 `json:"expires_at_ms"`
}

type RecoveryReissueConfirmationResultRequest struct {
	ChallengeID string `json:"challenge_id"`
}

func (r RecoveryReissueConfirmationResultRequest) Validate() error {
	return requireMessageUUID(r.ChallengeID, "challenge_id")
}

// The states auth_recovery_reissue_confirmation_result reports.
const (
	RecoveryReissueStateWaiting   = "waiting"
	RecoveryReissueStateConfirmed = "confirmed"
	RecoveryReissueStateCancelled = "cancelled"
	RecoveryReissueStateExpired   = "expired"
)

type RecoveryReissueConfirmationResultResponseData struct {
	State string `json:"state"`
}

// RecoveryReissueConfirmationTries is how many passwords one request takes.
const RecoveryReissueConfirmationTries = 5

// The operations of `dragpass-keeper account replace-recovery-key` on the
// running Keeper. Like the operator command's they are not actions, and they
// travel only on the command channel (localrpc).
const (
	AccountCommandReissueRead    = "recovery_key_reissue_read"
	AccountCommandReissueConfirm = "recovery_key_reissue_confirm"
	AccountCommandReissueCancel  = "recovery_key_reissue_cancel"
)

// AccountCommandRequest carries the typed password, which the running Keeper
// checks itself: a message from another program that reached the channel is
// worth nothing without it. Password is the UTF-8 text; JSON carries it as
// Base64, so no string of it is made.
type AccountCommandRequest struct {
	Op          string `json:"op"`
	ChallengeID string `json:"challenge_id,omitempty"`
	Password    []byte `json:"password_b64,omitempty"`
}

// Wipe clears the typed password.
func (r *AccountCommandRequest) Wipe() { clear(r.Password) }

// IsAccountCommandOp tells this command's messages from the operator command's.
func IsAccountCommandOp(op string) bool {
	switch op {
	case AccountCommandReissueRead, AccountCommandReissueConfirm, AccountCommandReissueCancel:
		return true
	}
	return false
}

type AccountCommandReissueReadData struct {
	ChallengeToken string `json:"challenge_token"`
	Alias          string `json:"alias"`
	// ReplacedOpenedAt is when the request that this one replaced was opened
	// (Unix seconds), absent when it replaced none.
	ReplacedOpenedAt int64 `json:"replaced_opened_at,omitempty"`
}

// AccountCommandReissueConfirmData answers every checked password. A wrong one
// says how many tries the request has left; with none left it has ended.
type AccountCommandReissueConfirmData struct {
	Confirmed bool `json:"confirmed"`
	TriesLeft int  `json:"tries_left"`
}
