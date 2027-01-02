package handlers

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// serverTokenActions are the actions that verify a server-signed token their
// caller hands over, each with everything before that check valid.
func serverTokenActions(s *operatorStage) map[string]func(token string) proto.BaseResponse {
	b64 := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	return map[string]func(token string) proto.BaseResponse{
		"verifyServerSig": func(token string) proto.BaseResponse {
			_, response := verifyServerSig(s.deps, token, "sig", 1, "test")
			return response
		},
		"signchallengetoken": func(token string) proto.BaseResponse {
			return HandleSignChallengeToken(s.deps, proto.SignChallengeTokenRequest{ChallengeToken: token, Signature: "sig"})
		},
		"recovery_session_open": func(token string) proto.BaseResponse {
			return HandleRecoverySessionOpen(s.deps, proto.RecoverySessionOpenRequest{ChallengeToken: token, Signature: "sig", WrappedKeeperB64: b64, WrapKeyB64: b64})
		},
		"recoverysign": func(token string) proto.BaseResponse {
			return HandleRecoverySign(s.deps, proto.RecoverySignRequest{ChallengeToken: token, Signature: "sig", RecoveryHandle: b64})
		},
		"savesessioncode": func(token string) proto.BaseResponse {
			return HandleSaveSessionCode(s.deps, proto.SaveSessionCodeRequest{EncryptedSessionCode: token, Signature: "sig"})
		},
		"auth_recovery_prepare": func(token string) proto.BaseResponse {
			return HandleAuthRecoveryPrepare(s.deps, proto.AuthRecoveryPrepareRequest{
				Alias: opAlias, EnteredKeyHandle: b64, ChallengeToken: token, Signature: "sig", WrappedKeeperB64: b64,
				RecoveryKeyVersion: 1, NewRecoveryKey: opRecovery, AccountID: opAccount, RotatedAt: opIssued,
			})
		},
		"auth_login_pending_sign_challenge": func(token string) proto.BaseResponse {
			return HandleAuthLoginPendingSignChallenge(s.deps, proto.AuthLoginPendingSignChallengeRequest{
				ChallengeToken: token, Signature: "sig", AccountKeyFingerprint: strings.Repeat("ab", 32),
				AccountKeySignature: "sig", Password: "x", EncryptedDEKB64: b64,
			})
		},
		"dek_rewrap_with_old_key_to_self": func(token string) proto.BaseResponse {
			return HandleDEKRewrapWithOldKeyToSelf(s.deps, proto.DEKRewrapWithOldKeyToSelfRequest{
				ChallengeToken: token, Signature: "sig", RecoveryHandle: b64, EncryptedGroupDEK: b64,
			})
		},
		"rotate_user_keypair_prepare": func(token string) proto.BaseResponse {
			return HandleRotateUserKeypairPrepare(s.deps, proto.RotateUserKeypairPrepareRequest{
				ChallengeToken: token, ServerSignature: "sig", AccountID: opAccount, Reason: "voluntary", RotatedAt: opIssued,
			})
		},
		"rotate_user_keypair_promote": func(token string) proto.BaseResponse {
			return HandleRotateUserKeypairPromote(s.deps, proto.RotateUserKeypairPromoteRequest{
				ConfirmationToken: "x", ConfirmationPayload: token, ConfirmationSignature: "sig",
			})
		},
		"mls_leaf_declare": func(token string) proto.BaseResponse {
			return HandleMLSLeafDeclare(s.deps, proto.MLSLeafDeclareRequest{
				ChallengeToken: token, ServerSignature: "sig", AccountID: opAccount, DeviceID: opReplaced,
				NotBefore: opIssued, NotAfter: opIssued + 86400, Reason: "enroll",
			})
		},
		"mls_leaf_promote": func(token string) proto.BaseResponse {
			return HandleMLSLeafPromote(s.deps, proto.MLSLeafPromoteRequest{AcceptanceToken: token, ServerSignature: "sig"})
		},
		"mls_key_package_generate": func(token string) proto.BaseResponse {
			return HandleMLSKeyPackageGenerate(s.deps, proto.MLSKeyPackageGenerateRequest{
				ChallengeToken: token, ServerSignature: "sig", AccountID: opAccount, DeviceID: opReplaced, Count: 1,
			})
		},
	}
}

// Every action that verifies a server-signed token its caller hands over,
// with everything before that check valid. The verifier here accepts any
// signature, so only the refusal of the prefix stands between a request of
// the operator proof and, for example, an account key signature over it.
func TestEveryOtherActionRefusesAnOperatorRecoveryRequest(t *testing.T) {
	s := newOperatorStage(t)
	actions := serverTokenActions(s)
	for _, version := range []string{"1", "2"} {
		request := strings.Replace(s.fields(t, "start").token(), "proof|1|", "proof|"+version+"|", 1)
		for name, run := range actions {
			before := s.store.Snapshot()
			response := run(request)
			if response.Success || response.ErrorCode != string(errs.ErrCodeValidation) || !strings.Contains(response.Error, "operator recovery proof") {
				t.Errorf("%s with version %s: %+v", name, version, response)
			}
			if !maps.Equal(before, s.store.Snapshot()) {
				t.Errorf("%s changed the keyring", name)
			}
		}
	}
	if ok, response := verifyServerSig(s.deps, "dragpass.operatorhandoff|1|x", "sig", 1, "test"); !ok {
		t.Fatalf("another token: %+v", response)
	}
}

// The other way past the prefix refusal would be a handler that hands the
// verifier a token as its caller sent it. Every direct use of the verifier
// must build what it verifies itself (a canonical with its own domain), and
// only the operator proof and the recovery key re-issue may use the check
// without the refusal.
func TestHandlersVerifyRawTokensOnlyThroughThePrefixRefusal(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	direct, unrefused := 0, map[string]int{}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			if fn, ok := call.Fun.(*ast.Ident); ok && fn.Name == "checkServerSig" {
				unrefused[name]++
			}
			method, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !(method.Sel.Name == "Verify" && len(call.Args) == 3 || method.Sel.Name == "VerifyLabeled" && len(call.Args) == 4) {
				return true
			}
			if receiver, ok := method.X.(*ast.SelectorExpr); !ok || receiver.Sel.Name != "ServerKeyVerifier" {
				return true
			}
			direct++
			if name != "server_sig.go" && !buildsCanonical(call.Args[0]) {
				t.Errorf("%s verifies a token it did not build; use verifyServerSig", fset.Position(call.Pos()))
			}
			return true
		})
	}
	if direct < 10 {
		t.Fatalf("found only %d uses of the verifier; the scan is broken", direct)
	}
	if len(unrefused) != 3 || unrefused["server_sig.go"] != 1 || unrefused["operator_recovery_proof.go"] != 1 || unrefused["recovery_key_reissue.go"] != 1 {
		t.Fatalf("the check without the refusal is used in %v", unrefused)
	}
}

func buildsCanonical(arg ast.Expr) bool {
	switch value := arg.(type) {
	case *ast.Ident:
		return value.Name == "canonical"
	case *ast.CallExpr:
		switch fn := value.Fun.(type) {
		case *ast.Ident:
			return strings.HasPrefix(fn.Name, "canonical")
		case *ast.SelectorExpr:
			return strings.HasSuffix(fn.Sel.Name, "Canonical")
		}
	}
	return false
}
