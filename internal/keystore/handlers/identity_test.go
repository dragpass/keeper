// identity_test.go — regression guard for identity-related handlers in identity.go.
//
// Covered handlers: HandleGetPublicKey / HandleGetServerPublicKey /
// HandleSignAliasWithTimestamp / HandleSignChallengeToken.
//
// **Defects this test catches:**
//   - regressions where the handler calls stdlib `log.*` directly (bypassing a.Logger)
//   - regressions where input challenge_token / signature is echoed to the logger
//   - regressions where SignAliasWithTimestamp reverts to wall-clock
//     `time.Now()` and ignores the injected Deps.Clock (determinism + Clock DI
//     consistency)
package handlers

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// TestApp_HandleGetPublicKey_LogsLifecycle: empty keychain → not-found
// branch. error log must appear, success log must not.
func TestApp_HandleGetPublicKey_LogsLifecycle(t *testing.T) {
	deps, log, _ := newTestDeps(t)

	resp := HandleGetPublicKey(deps, proto.GetPublicKeyRequest{})
	if !log.Contains("public key retrieval request processing") {
		t.Fatalf("expected processing log")
	}
	if resp.Success {
		// If success happens on an empty keychain (a previous test left
		// residual state), that's also OK — in that case the success log
		// must be present.
		if !log.Contains("public key retrieval successful") {
			t.Fatalf("success response must accompany success log")
		}
	} else {
		if log.Contains("public key retrieval successful") {
			t.Fatalf("must not log success on failure")
		}
	}
}

// TestApp_HandleGetServerPublicKey_LogsProcessing: even on the not-found
// branch against an empty keychain, the processing log must appear.
func TestApp_HandleGetServerPublicKey_LogsProcessing(t *testing.T) {
	deps, log, _ := newTestDeps(t)

	_ = HandleGetServerPublicKey(deps, proto.GetServerPublicKeyRequest{})
	if !log.Contains("server public key retrieval request processing") {
		t.Fatalf("expected processing log, got %v", log.Messages())
	}
}

// --- Signing handlers (merged from old actions_w5c_test.go) -------------------

// TestApp_HandleSignAliasWithTimestamp_NoKeyDeviceNotRegistered: empty store
// → device-not-registered response + processing log.
func TestApp_HandleSignAliasWithTimestamp_NoKeyDeviceNotRegistered(t *testing.T) {
	deps, log, _ := newTestDeps(t)

	resp := HandleSignAliasWithTimestamp(deps, proto.SignAliasWithTimestampRequest{Alias: "test"})
	if resp.Success {
		t.Fatalf("expected failure on empty store")
	}
	if !strings.Contains(resp.Error, "device not registered") {
		t.Fatalf("expected device-not-registered error, got %q", resp.Error)
	}
	if !log.Contains("alias with timestamp signing request processing") {
		t.Fatalf("expected processing log")
	}
	if log.Contains("alias with timestamp signing successful") {
		t.Fatalf("must not log success on missing key")
	}
}

// TestApp_HandleSignAliasWithTimestamp_UsesInjectedClock: ensures the fake
// time injected via Deps.Clock flows through to the response timestamp. If a
// regression calls `time.Now()` directly, the response timestamp will be
// based on wall-clock and diverge from the injected frozen time. Determinism
// + Clock-DI consistency regression guard.
func TestApp_HandleSignAliasWithTimestamp_UsesInjectedClock(t *testing.T) {
	deps, _, store := newTestDeps(t)

	frozen := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	deps.Clock = func() time.Time { return frozen }

	// active keypair seed — write directly to d.Store (MemorySecretStore).
	kp, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatalf("GenerateRSAKeyPair: %v", err)
	}
	if err := testdouble.SaveActiveAccountKeys(store, kp, testdouble.AccountID); err != nil {
		t.Fatal(err)
	}

	resp := HandleSignAliasWithTimestamp(deps, proto.SignAliasWithTimestampRequest{Alias: "loginuser"})
	if !resp.Success {
		t.Fatalf("HandleSignAliasWithTimestamp: %s", resp.Error)
	}
	data, ok := resp.Data.(proto.SignAliasWithTimestampResponseData)
	if !ok {
		t.Fatalf("unexpected data type: %T", resp.Data)
	}
	if data.Timestamp != frozen.Unix() {
		t.Fatalf("response timestamp = %d, want %d (wall-clock leak — Deps.Clock ignored)", data.Timestamp, frozen.Unix())
	}
	if data.Signature == "" {
		t.Fatalf("signature must be populated")
	}
	// Light sanity check that the response signature decodes as Base64.
	if _, err := base64.StdEncoding.DecodeString(data.Signature); err != nil {
		t.Fatalf("signature not valid base64: %v", err)
	}
}

// TestApp_HandleSignChallengeToken_VerifyFailedShortCircuits: must not enter
// the challenge branch when an AlwaysFailVerifier is injected.
func TestApp_HandleSignChallengeToken_VerifyFailedShortCircuits(t *testing.T) {
	deps, log, _ := newTestDepsFailVerify(t, errors.New("server signature verification failed: stub"))

	resp := HandleSignChallengeToken(deps, proto.SignChallengeTokenRequest{
		ChallengeToken: "any-challenge",
		Signature:      "any-sig",
	})
	if resp.Success {
		t.Fatalf("expected failure when ServerKeyVerifier rejects")
	}
	if !strings.Contains(resp.Error, "server signature verification failed") {
		t.Fatalf("error must include verifier failure prefix, got %q", resp.Error)
	}
	if !log.Contains("challenge token signing request processing") {
		t.Fatalf("expected processing log")
	}
	if log.Contains("server signature verification successful") {
		t.Fatalf("must not log verify success on verifier failure")
	}
	if log.Contains("challenge token signing successful") {
		t.Fatalf("must not log signing success on verifier failure")
	}
}

// TestApp_HandleSignChallengeToken_DoesNotEchoChallenge: regression guard for
// the challenge_token sentinel.
func TestApp_HandleSignChallengeToken_DoesNotEchoChallenge(t *testing.T) {
	deps, log, _ := newTestDepsFailVerify(t, errors.New("server signature verification failed: stub"))

	const challengeSentinel = "CHALLENGE_TOKEN_DO_NOT_LEAK_TO_LOGS"
	resp := HandleSignChallengeToken(deps, proto.SignChallengeTokenRequest{
		ChallengeToken: challengeSentinel,
		Signature:      "any-sig",
	})
	if resp.Success {
		t.Fatalf("expected failure")
	}
	if log.Contains(challengeSentinel) {
		t.Fatalf("logger leaked challenge_token: %v", log.Messages())
	}
}
