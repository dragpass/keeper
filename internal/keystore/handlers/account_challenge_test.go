package handlers

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

const (
	uuidChallenge = "0b6f7f9e-3f0e-4c39-9a53-8d1f6f2f7a10"
	serverRequest = "dragpass.operatorhandoff|1|c1|" + testdouble.AccountID + "|device|https://console.dragpass.app|1758240000|1758240120"
)

// challengeSigner is one action that signs a challenge its caller hands over
// with an account signing key. Every server signature in its request is valid,
// so the form of the challenge is all that can refuse it.
type challengeSigner struct {
	store *testdouble.MemorySecretStore
	// signer is the key a statement in place of the challenge would be
	// signed with.
	signer *crypto.KeyPair
	// run returns the signatures over the challenge by public key PEM.
	run func(challenge string) (proto.BaseResponse, map[string]string)
}

func newChallengeSigners(t *testing.T) map[string]challengeSigner {
	t.Helper()
	signers := map[string]challengeSigner{}

	signDeps, _, signStore := newTestDeps(t)
	_, active := seedActiveKeypairForRotateTest(t, signStore)
	signers["signchallengetoken"] = challengeSigner{signStore, active, func(challenge string) (proto.BaseResponse, map[string]string) {
		response := HandleSignChallengeToken(signDeps, proto.SignChallengeTokenRequest{ChallengeToken: challenge, Signature: "sig"})
		if !response.Success {
			return response, nil
		}
		return response, map[string]string{active.PublicKey: response.Data.(proto.SignChallengeTokenResponseData).Signature}
	}}

	rotateDeps, _, rotateStore := newTestDeps(t)
	_, rotating := seedActiveKeypairForRotateTest(t, rotateStore)
	signers["rotate_user_keypair_prepare"] = challengeSigner{rotateStore, rotating, func(challenge string) (proto.BaseResponse, map[string]string) {
		response := HandleRotateUserKeypairPrepare(rotateDeps, proto.RotateUserKeypairPrepareRequest{
			AccountID: testdouble.AccountID, Reason: proto.KeyRotationReasonVoluntary, RotatedAt: 1758240000,
			ChallengeToken: challenge, ServerSignature: "sig",
		})
		if !response.Success {
			return response, nil
		}
		data := response.Data.(proto.RotateUserKeypairPrepareResponseData)
		return response, map[string]string{rotating.PublicKey: data.OldSignature, data.NewPublicKey: data.NewSignature}
	}}

	recovered := newRecoveryStage(t, true)
	handle := openTestRecoverySession(t, recovered.deps, recoveryBundleOf(t, recovered.oldKey.pair))
	signers["recoverysign"] = challengeSigner{recovered.store, recovered.oldKey.pair, func(challenge string) (proto.BaseResponse, map[string]string) {
		response := HandleRecoverySign(recovered.deps, proto.RecoverySignRequest{ChallengeToken: challenge, Signature: "sig", RecoveryHandle: handle})
		if !response.Success {
			return response, nil
		}
		return response, map[string]string{recovered.oldKey.pair.PublicKey: response.Data.(proto.RecoverySignResponseData).Signature}
	}}

	stage := newRecoveryStage(t, true)
	signers["auth_recovery_prepare"] = challengeSigner{stage.store, stage.oldKey.pair, func(challenge string) (proto.BaseResponse, map[string]string) {
		request := stage.prepareRequest(stage.begin(t, stageRecoveryKey))
		request.ChallengeToken = challenge
		response := HandleAuthRecoveryPrepare(stage.deps, request)
		if !response.Success {
			return response, nil
		}
		data := response.Data.(proto.AuthRecoveryPrepareResponseData)
		stage.deps.RecoverySessions.Close(data.RecoveryHandle)
		return response, map[string]string{stage.oldKey.pair.PublicKey: data.OldChallengeSignature}
	}}

	device := newPendingDevice(t, "recovery", true)
	signers["auth_login_pending_sign_challenge"] = challengeSigner{device.store, device.staged, func(challenge string) (proto.BaseResponse, map[string]string) {
		fingerprint := stagedFingerprint(device.staged)
		request := device.challengeRequest(fingerprint)
		request.ChallengeToken = challenge
		request.Signature = serverSigned(challenge)
		request.AccountKeySignature = serverSigned(proto.LoginAccountKeyBinding(challenge, fingerprint))
		response := HandleAuthLoginPendingSignChallenge(device.deps, request)
		if !response.Success {
			return response, nil
		}
		return response, map[string]string{device.staged.PublicKey: response.Data.(proto.SignChallengeTokenResponseData).Signature}
	}}
	return signers
}

// The server writes the challenge. A statement of the account key handed over
// as one would come back signed, and peers would accept the encryption key or
// the rotation the server wrote into it.
func TestAStatementIsNotSignedAsAChallenge(t *testing.T) {
	attacker, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := func(publicPEM string) string { return crypto.AccountKeyFingerprint([]byte(publicPEM)) }
	for name, signer := range newChallengeSigners(t) {
		for what, challenge := range map[string]string{
			"an encryption key statement": proto.AccountEncryptionKeyCanonical(testdouble.AccountID,
				fingerprint(signer.signer.PublicKey), fingerprint(attacker.PublicKey), string(crypto.AccountEncryptionKey.Algorithm())),
			"a key rotation statement": proto.KeyRotationCanonical(testdouble.AccountID,
				fingerprint(signer.signer.PublicKey), fingerprint(attacker.PublicKey), 1758240000, proto.KeyRotationReasonVoluntary),
			"an overlong token": strings.Repeat("a", 129),
		} {
			before := signer.store.Snapshot()
			response, _ := signer.run(challenge)
			if response.Success || response.ErrorCode != string(errs.ErrCodeValidation) || response.Data != nil {
				t.Errorf("%s with %s: success %t, code %q; want validation_error without data",
					name, what, response.Success, response.ErrorCode)
			}
			if !maps.Equal(before, signer.store.Snapshot()) {
				t.Errorf("%s with %s changed the keyring", name, what)
			}
		}
		// A request the server writes in full. Only the sign-in action signs
		// one, with the active key; the keys of a rotation, a recovery or a
		// pending sign-in sign a token and nothing else.
		before := signer.store.Snapshot()
		response, signatures := signer.run(serverRequest)
		if name == "signchallengetoken" {
			if !response.Success {
				t.Errorf("%s with a server request: %s (%s)", name, response.Error, response.ErrorCode)
			}
			for publicKey, signature := range signatures {
				if !verifiesWith(t, publicKey, serverRequest, signature) {
					t.Errorf("%s with a server request: the signature is not the account key's", name)
				}
			}
		} else if response.Success || response.ErrorCode != string(errs.ErrCodeValidation) || response.Data != nil {
			t.Errorf("%s with a server request: success %t, code %q; want validation_error without data",
				name, response.Success, response.ErrorCode)
		}
		if !maps.Equal(before, signer.store.Snapshot()) {
			t.Errorf("%s with a server request changed the keyring", name)
		}

		response, signatures = signer.run(uuidChallenge)
		if !response.Success {
			t.Errorf("%s with a UUID: %s (%s)", name, response.Error, response.ErrorCode)
			continue
		}
		for publicKey, signature := range signatures {
			if !verifiesWith(t, publicKey, uuidChallenge, signature) {
				t.Errorf("%s with a UUID: the signature is not the account key's", name)
			}
		}
	}
}

// accountChallenge is the only way from a request's challenge to an account
// signing key. A handler that passes a request field, or anything called a
// challenge or a token, to a signing function goes around it.
func TestNoHandlerSignsARequestFieldAsItCame(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	seen := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || name == "account_challenge.go" {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || len(call.Args) != 2 {
				return true
			}
			function := ""
			switch fn := call.Fun.(type) {
			case *ast.Ident:
				function = fn.Name
			case *ast.SelectorExpr:
				function = fn.Sel.Name
			}
			if function != "signDataSecure" && function != "SignDataSecure" && function != "SignData" {
				return true
			}
			seen++
			signed := ""
			switch data := call.Args[1].(type) {
			case *ast.Ident:
				signed = data.Name
			case *ast.SelectorExpr:
				signed = fmt.Sprintf("%s.%s", data.X, data.Sel.Name)
			}
			lower := strings.ToLower(signed)
			if strings.HasPrefix(lower, "req") || strings.Contains(lower, "challenge") || strings.Contains(lower, "token") {
				t.Errorf("%s signs %s; use acceptAccountChallenge", fset.Position(call.Pos()), signed)
			}
			return true
		})
	}
	if seen < 8 {
		t.Fatalf("found only %d signing calls; the scan is broken", seen)
	}
}
