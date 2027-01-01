package proto

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/crypto"
)

func TestValidateChallengeToken(t *testing.T) {
	for _, token := range []string{
		"0b6f7f9e-3f0e-4c39-9a53-8d1f6f2f7a10", "a", "AZaz09_-", strings.Repeat("x", 128),
	} {
		if err := ValidateChallengeToken(token); err != nil {
			t.Errorf("%q is refused: %v", token, err)
		}
	}
	for _, token := range []string{
		"", strings.Repeat("x", 129), "a|b", "a.b", "a:b", "a b", "a\n", "\x00", "a/b", "a+b", "a=", "é", "{}",
	} {
		if err := ValidateChallengeToken(token); !IsValidationError(err) {
			t.Errorf("%q: %v, want a validation error", token, err)
		}
	}
}

// One sample of every text an account signing key signs, and of the server's
// login binding. A format added for the account key belongs in this table.
func TestNoAccountStatementIsAChallengeToken(t *testing.T) {
	const account, device = "11111111-2222-4333-8444-555555555555", "22222222-2222-4333-8444-555555555555"
	const conversation = "33333333-2222-4333-8444-555555555555"
	const at = int64(1758240000)
	fingerprintA, fingerprintB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	requestKey, _, err := crypto.RequestKey.Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	requestKeyBinding, err := RequestKeyBinding{
		AccountID: account, DeviceID: device, PublicKey: base64.StdEncoding.EncodeToString(requestKey),
	}.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	for name, statement := range map[string]string{
		"account encryption key": AccountEncryptionKeyCanonical(account, fingerprintA, fingerprintB, AccountEncryptionKeyAlg),
		"key rotation":           KeyRotationCanonical(account, fingerprintA, fingerprintB, at, KeyRotationReasonVoluntary),
		"key enrollment":         AccountKeyEnrollmentCanonical(account, fingerprintA),
		"recovery key re-issue":  RecoveryKeyReissueCanonical(1, "seed", "wrapped"),
		"request key binding":    requestKeyBinding,
		"operator verifier":      OperatorRecoveryVerifierCanonical(conversation, base64.StdEncoding.EncodeToString(requestKey)),
		"mls leaf declaration":   MLSLeafCanonical(account, device, fingerprintA, at, at+1, MLSLeafReasonEnroll),
		"mls rejoin": MLSRejoinStatementCanonical(MLSRejoinStatement{
			ConversationID: conversation, AccountID: account, DeviceID: device, SignatureKeyFingerprint: fingerprintA, RequestedAt: at,
		}),
		"mls leave":             MLSLeaveCanonical(MLSLeaveStatement{ConversationID: conversation, AccountID: account, RequestedAt: at}),
		"mls device revocation": MLSDeviceRevocationCanonical(MLSDeviceRevocation{AccountID: account, DeviceID: device, RevokedAt: at}),
		"org member removal": MLSOrgRemovalCanonical(MLSOrgRemovalStatement{
			OrgID: conversation, RemovedAccountID: account, AdminAccountID: account, RemovedAt: at,
		}),
		"login alias":         fmt.Sprintf("%s:%d", "alice", at),
		"login account key":   LoginAccountKeyBinding("token", fingerprintA),
		"mls commit":          MLSCommitAttestationCanonical(conversation, 1, fingerprintA, MLSCommitAttestation{}),
		"mls commit, minimal": MLSCommitAttestationCanonical("", 0, "", MLSCommitAttestation{}),
	} {
		if ValidateChallengeToken(statement) == nil {
			t.Errorf("the %s statement would be signed as a challenge: %q", name, statement)
		}
	}
}
