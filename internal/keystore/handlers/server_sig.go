// Server signature failures are normalized at the handler boundary.

package handlers

import (
	"strings"

	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// verifyServerSig is the shared check of a token the caller handed over. It
// refuses an operator recovery proof request, in any version: the server signs
// those with the same key, and no other action may sign or accept one. Only
// operator_recovery_proof_open uses checkServerSig, after its own parse.
func verifyServerSig(d Deps, token, sig string, version uint, context string) (bool, proto.BaseResponse) {
	if resp, refused := refuseOperatorRequest(d, token, context); refused {
		return false, resp
	}
	return checkServerSig(d, token, sig, version, context)
}

func refuseOperatorRequest(d Deps, token, context string) (proto.BaseResponse, bool) {
	if !strings.HasPrefix(token, proto.OperatorRecoveryRequestDomain) {
		return proto.BaseResponse{}, false
	}
	d.Logger.Println(context + " refused: the token is an operator recovery proof request")
	return errs.CodeResponse(errs.ErrCodeValidation, "an operator recovery proof request is not accepted by this action"), true
}

func checkServerSig(d Deps, token, sig string, version uint, context string) (bool, proto.BaseResponse) {
	if err := d.ServerKeyVerifier.Verify(token, sig, version); err != nil {
		d.Logger.Printf("%s server signature verification error: %v", context, err)
		return false, errs.CodeResponse(errs.ErrCodeCryptoFailure, err.Error())
	}
	d.Logger.Println(context + " server signature verification successful")
	return true, proto.BaseResponse{}
}
