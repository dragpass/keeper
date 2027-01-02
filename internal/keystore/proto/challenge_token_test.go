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

func TestValidateChallengeOrServerRequest(t *testing.T) {
	const account = "11111111-2222-4333-8444-555555555555"
	accepted := []string{
		"0b6f7f9e-3f0e-4c39-9a53-8d1f6f2f7a10",
		"dragpass.operatorhandoff|1|c1|" + account + "|device|https://console.dragpass.app:8443|1758240000|1758240120",
		"dragpass.orgipemergency|1|a|b|c|d|add_observed_ip|203.0.113.7/32|" + strings.Repeat("a", 64) + "|" + strings.Repeat("b", 64) + "|3|600|3600|1758240000|1758240120",
		"dragpass.orgipemergencyexec|1|a|b|c|d|e|2001:db8::/64|" + strings.Repeat("b", 64) + "|3|1758240000|1758240120",
		"dragpass.orgipoperator|1|challenge|request|org",
		"dragpass.orgemergencycode|1|org|" + account + "|4",
		"dragpass.operatorhandoff|1|" + strings.Repeat("x", 2048-len("dragpass.operatorhandoff|1|")),
	}
	for _, text := range accepted {
		if err := ValidateChallengeOrServerRequest(text); err != nil {
			t.Errorf("%q is refused: %v", text, err)
		}
	}
	for _, text := range []string{
		"",
		"a|b",
		// The domain is listed by its whole first two fields.
		"dragpass.operatorhandoff|2|c1", "dragpass.operatorhandoffx|1|c1", "dragpass.operatorhandoff", "dragpass.operatorhandoff|1",
		" dragpass.operatorhandoff|1|c1", "Dragpass.operatorhandoff|1|c1",
		// An account statement placed after a listed domain's name is another domain.
		"dragpass.orgipemergency.account-encryption-key|1|" + account,
		// A server request has no space, control character or byte outside ASCII.
		"dragpass.operatorhandoff|1|c1 c2", "dragpass.operatorhandoff|1|c1\nc2", "dragpass.operatorhandoff|1|c1\x00", "dragpass.operatorhandoff|1|é",
		"dragpass.operatorhandoff|1|" + strings.Repeat("x", 2049-len("dragpass.operatorhandoff|1|")),
		OperatorRecoveryRequestDomain + "|1|x",
	} {
		if err := ValidateChallengeOrServerRequest(text); !IsValidationError(err) {
			t.Errorf("%q: %v, want a validation error", text, err)
		}
	}
}

// One sample of every text an account signing key signs, and of the server's
// login binding. A format added for the account key belongs in this table.
func TestNoAccountStatementIsAChallenge(t *testing.T) {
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
		"account encryption key": AccountEncryptionKeyCanonical(account, fingerprintA, fingerprintB, string(crypto.AccountEncryptionKey.Algorithm())),
		"key rotation":           KeyRotationCanonical(account, fingerprintA, fingerprintB, at, KeyRotationReasonVoluntary),
		"key enrollment":         AccountKeyEnrollmentCanonical(account, fingerprintA),
		"recovery key re-issue":  RecoveryKeyReissueCanonical(RecoveryKeyReissueRequest{ChallengeID: conversation, Basis: RecoveryKeyReissueBasisPassword, WrappedKeyHash: fingerprintA}, 1, "seed", "wrapped"),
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
		if ValidateChallengeOrServerRequest(statement) == nil {
			t.Errorf("the %s statement would be signed as a server request: %q", name, statement)
		}
	}
}
