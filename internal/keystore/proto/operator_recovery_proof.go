// operator_recovery_proof.go — the server-signed request an operator answers
// by proving the account's RK24, the two App actions around it and the
// messages of the terminal command. The RK24 is typed only into
// `dragpass-keeper operator recovery-key`; no payload here has a field for it.
// docs/protocol.md, "Operator recovery proof".

package proto

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"

	"github.com/dragpass/keeper/internal/keystore/crypto"
)

// OperatorRecoveryRequestDomain begins every request of this kind, in any
// version. Every other action refuses a token that begins with it.
const OperatorRecoveryRequestDomain = "dragpass.operatorrecoveryproof|"

// OperatorRecoveryRequestPrefix is the one version this Keeper signs.
const OperatorRecoveryRequestPrefix = OperatorRecoveryRequestDomain + "1|"

const operatorRecoveryVerifierPrefix = "dragpass.operatorrecoveryverifier|1|"

// The steps of an operator ceremony that need the RK24.
const (
	OperatorRecoveryStepRecord             = "record"
	OperatorRecoveryStepStart              = "start"
	OperatorRecoveryStepComplete           = "complete"
	OperatorRecoveryStepGenerationClaim    = "generation_claim"
	OperatorRecoveryStepGenerationComplete = "generation_complete"
)

// OperatorRecoveryRequestMaxLifetimeSeconds bounds expires - issued.
const OperatorRecoveryRequestMaxLifetimeSeconds = 600

const operatorRecoveryFieldCount = 15

// operatorRecoveryAbsent stands for a field the step does not have.
const operatorRecoveryAbsent = "-"

// OperatorRecoveryRequest is one parsed request. Its values are in the fixed
// forms ParseOperatorRecoveryRequest checks, so they are safe to print; they
// are trusted only once the server signature over the token is verified.
type OperatorRecoveryRequest struct {
	ChallengeID           string
	Step                  string
	DeploymentID          string
	AccountID             string
	DerivationAccountID   string
	OperatorID            string
	ReplacedOperatorID    string
	Generation            string
	CeremonyID            string
	ConsoleOrigin         string
	AccountKeyFingerprint string
	VerifierFingerprint   string
	WrappedKeyHash        string
	IssuedAt              int64
	ExpiresAt             int64
}

// IsGeneration reports whether the step belongs to a recovery generation,
// where the RK24 is the replaced operator's and not the signed-in account's.
func (r OperatorRecoveryRequest) IsGeneration() bool {
	return r.Step == OperatorRecoveryStepGenerationClaim || r.Step == OperatorRecoveryStepGenerationComplete
}

// ParseOperatorRecoveryRequest decodes the exact bytes the server signs and
// applies the rules of the step to every field. It checks no time against a
// clock and no signature.
func ParseOperatorRecoveryRequest(token string) (OperatorRecoveryRequest, error) {
	body, ok := strings.CutPrefix(token, OperatorRecoveryRequestPrefix)
	if !ok {
		return OperatorRecoveryRequest{}, newValidationError("challenge_token", "is not an operator recovery proof request of version 1")
	}
	fields := strings.Split(body, "|")
	if len(fields) != operatorRecoveryFieldCount {
		return OperatorRecoveryRequest{}, newValidationError("challenge_token", "has the wrong number of fields")
	}
	issued, err := operatorRecoveryTime(fields[13], "issued")
	if err != nil {
		return OperatorRecoveryRequest{}, err
	}
	expires, err := operatorRecoveryTime(fields[14], "expires")
	if err != nil {
		return OperatorRecoveryRequest{}, err
	}
	r := OperatorRecoveryRequest{
		ChallengeID: fields[0], Step: fields[1], DeploymentID: fields[2], AccountID: fields[3],
		DerivationAccountID: fields[4], OperatorID: fields[5], ReplacedOperatorID: fields[6], Generation: fields[7],
		CeremonyID: fields[8], ConsoleOrigin: fields[9], AccountKeyFingerprint: fields[10],
		VerifierFingerprint: fields[11], WrappedKeyHash: fields[12], IssuedAt: issued, ExpiresAt: expires,
	}
	if err := r.validate(); err != nil {
		return OperatorRecoveryRequest{}, err
	}
	return r, nil
}

func (r OperatorRecoveryRequest) validate() error {
	for _, id := range []struct{ value, field string }{
		{r.ChallengeID, "challenge id"}, {r.DeploymentID, "deployment id"}, {r.AccountID, "account id"},
		{r.DerivationAccountID, "derivation account id"}, {r.OperatorID, "operator id"}, {r.CeremonyID, "ceremony id"},
	} {
		if err := requireMessageUUID(id.value, id.field); err != nil {
			return err
		}
	}
	if err := requireConsoleOrigin(r.ConsoleOrigin); err != nil {
		return err
	}
	if err := requireMessageDigest(r.AccountKeyFingerprint, "account key fingerprint"); err != nil {
		return err
	}
	if r.ExpiresAt <= r.IssuedAt || r.ExpiresAt-r.IssuedAt > OperatorRecoveryRequestMaxLifetimeSeconds {
		return newValidationError("expires", "is outside the lifetime of a request")
	}
	switch r.Step {
	case OperatorRecoveryStepRecord, OperatorRecoveryStepStart, OperatorRecoveryStepComplete:
		if r.DerivationAccountID != r.AccountID {
			return newValidationError("derivation account id", "must be the account of the request in this step")
		}
		if r.ReplacedOperatorID != operatorRecoveryAbsent {
			return newValidationError("replaced operator id", "must be absent in this step")
		}
		if r.Generation != operatorRecoveryAbsent {
			return newValidationError("generation", "must be absent in this step")
		}
	case OperatorRecoveryStepGenerationClaim, OperatorRecoveryStepGenerationComplete:
		if err := requireMessageUUID(r.ReplacedOperatorID, "replaced operator id"); err != nil {
			return err
		}
		if r.ReplacedOperatorID == r.OperatorID {
			return newValidationError("replaced operator id", "must be another operator")
		}
		if r.DerivationAccountID == r.AccountID {
			return newValidationError("derivation account id", "must be the replaced operator's account in this step")
		}
		if err := requireGeneration(r.Generation); err != nil {
			return err
		}
	default:
		return newValidationError("step", "is unknown")
	}
	if r.Step == OperatorRecoveryStepRecord {
		if r.VerifierFingerprint != operatorRecoveryAbsent {
			return newValidationError("verifier fingerprint", "must be absent in this step")
		}
		return requireMessageDigest(r.WrappedKeyHash, "wrapped key hash")
	}
	if r.WrappedKeyHash != operatorRecoveryAbsent {
		return newValidationError("wrapped key hash", "must be absent in this step")
	}
	return requireMessageDigest(r.VerifierFingerprint, "verifier fingerprint")
}

// operatorRecoveryTime is a positive Unix second in its only decimal form.
func operatorRecoveryTime(value, field string) (int64, error) {
	seconds, err := strconv.ParseInt(value, 10, 64)
	if err != nil || seconds <= 0 || strconv.FormatInt(seconds, 10) != value {
		return 0, newValidationError(field, "must be a decimal Unix time in seconds")
	}
	return seconds, nil
}

func requireGeneration(value string) error {
	n, err := strconv.ParseUint(value, 10, 32)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != value {
		return newValidationError("generation", "must be a positive decimal number")
	}
	return nil
}

// consoleOriginPattern is the form ariadne accepts for the console origin:
// https, a lowercase DNS name with a dot, and at most a port. The last label
// starts with a letter, which leaves out IPv4 addresses. Nothing a terminal
// would interpret fits, which matters because the command prints it.
var consoleOriginPattern = regexp.MustCompile(
	`\Ahttps://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?(?::([1-9][0-9]{0,4}))?\z`)

func requireConsoleOrigin(value string) error {
	match := consoleOriginPattern.FindStringSubmatch(value)
	if match == nil || len(value) > 300 {
		return newValidationError("console origin", "must be an https origin")
	}
	if port, _ := strconv.Atoi(match[1]); port > 65535 {
		return newValidationError("console origin", "must be an https origin")
	}
	return nil
}

// OperatorRecoveryWrappedKeyHash is lowercase hex(sha256) over the Base64
// text of recovery_wrapped_keeper as the server stores it, the same form
// RecoveryKeyReissueCanonical uses.
func OperatorRecoveryWrappedKeyHash(wrappedKeeperB64 string) string {
	sum := sha256.Sum256([]byte(wrappedKeeperB64))
	return hex.EncodeToString(sum[:])
}

// OperatorRecoveryVerifierCanonical is what the account key signs in the
// record step. It binds the verifier to a holder of the account key. It does
// not prove that the account's recorded RK24 was typed: the RK24 re-issue
// action gives a paired App the account's signing key (with its encryption
// key) wrapped under a recovery key of the App's choosing. publicKeyB64 is the
// standard Base64 of the raw key.
func OperatorRecoveryVerifierCanonical(challengeID, publicKeyB64 string) string {
	return operatorRecoveryVerifierPrefix + challengeID + "|" + publicKeyB64
}

// DecodeOperatorRecoveryPublicKey accepts only the one Base64 form of a raw
// 32-byte Ed25519 key, since the text itself is what the account key signs.
func DecodeOperatorRecoveryPublicKey(publicKeyB64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(publicKeyB64)
	if err != nil || !crypto.RecoveryProofKey.ValidPublicKey(raw) || base64.StdEncoding.EncodeToString(raw) != publicKeyB64 {
		return nil, newValidationError("verifier_public_key", "must be the standard Base64 of a 32-byte key")
	}
	return raw, nil
}

// OperatorRecoveryVerifierFingerprint is lowercase hex(sha256(raw public key)).
func OperatorRecoveryVerifierFingerprint(publicKeyB64 string) (string, error) {
	raw, err := DecodeOperatorRecoveryPublicKey(publicKeyB64)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// OperatorRecoveryProofOpenRequest hands Keeper one server-signed request.
type OperatorRecoveryProofOpenRequest struct {
	ChallengeToken   string `json:"challenge_token"`
	Signature        string `json:"signature"`                    // server signature over challenge_token
	ServerKeyVersion uint   `json:"server_key_version,omitempty"` // falls back to active when 0
	// WrappedKeeperB64 is the account's recovery_wrapped_keeper, exactly as
	// the server stores it. Only the record step has one, and its hash is in
	// the signed token.
	WrappedKeeperB64 string `json:"wrapped_keeper_b64,omitempty"`
}

func (r OperatorRecoveryProofOpenRequest) Validate() error {
	request, err := ParseOperatorRecoveryRequest(r.ChallengeToken)
	if err != nil {
		return err
	}
	if err := requireString(r.Signature, "signature"); err != nil {
		return err
	}
	if request.Step != OperatorRecoveryStepRecord {
		if r.WrappedKeeperB64 != "" {
			return newValidationError("wrapped_keeper_b64", "must be absent in this step")
		}
		return nil
	}
	if OperatorRecoveryWrappedKeyHash(r.WrappedKeeperB64) != request.WrappedKeyHash {
		return newValidationError("wrapped_keeper_b64", "is not the wrapped key the request names")
	}
	return nil
}

type OperatorRecoveryProofOpenResponseData struct {
	ExpiresAtMs int64 `json:"expires_at_ms"`
}

type OperatorRecoveryProofResultRequest struct {
	ChallengeID string `json:"challenge_id"`
}

func (r OperatorRecoveryProofResultRequest) Validate() error {
	return requireMessageUUID(r.ChallengeID, "challenge_id")
}

// The states operator_recovery_proof_result reports.
const (
	OperatorRecoveryStateWaiting   = "waiting"
	OperatorRecoveryStateDone      = "done"
	OperatorRecoveryStateCancelled = "cancelled"
	OperatorRecoveryStateExpired   = "expired"
)

// OperatorRecoveryProofResultResponseData carries the proof once, with state
// done. VerifierSignature is set only for the record step.
type OperatorRecoveryProofResultResponseData struct {
	State             string `json:"state"`
	Proof             string `json:"proof,omitempty"`
	VerifierPublicKey string `json:"verifier_public_key,omitempty"`
	VerifierSignature string `json:"verifier_signature,omitempty"`
}

// The operations of `dragpass-keeper operator recovery-key` on the running
// Keeper. They are not actions: they travel only on the command's own sealed
// channel (localrpc), which neither the App nor the Extension has a key for.
const (
	OperatorCommandRead     = "read"
	OperatorCommandComplete = "complete"
	OperatorCommandCancel   = "cancel"
)

// OperatorCommandRequest has no field for the RK24: it stays in the command's
// own process. VerifierSignature goes with a completion of the record step
// only: the account key's signature over OperatorRecoveryVerifierCanonical,
// made by the command, which opened that key with the RK24.
type OperatorCommandRequest struct {
	Op                string `json:"op"`
	ChallengeID       string `json:"challenge_id,omitempty"`
	Proof             string `json:"proof,omitempty"`
	VerifierPublicKey string `json:"verifier_public_key,omitempty"`
	VerifierSignature string `json:"verifier_signature,omitempty"`
}

// OperatorCommandReadData is the open request. Alias and WrappedKeeperB64 are
// set only for the record step, whose check unwraps the account key.
type OperatorCommandReadData struct {
	ChallengeToken   string `json:"challenge_token"`
	Alias            string `json:"alias,omitempty"`
	WrappedKeeperB64 string `json:"wrapped_keeper_b64,omitempty"`
}
