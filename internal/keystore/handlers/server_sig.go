// Server signature failures are normalized at the handler boundary.

package handlers

import (
	"strings"

	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// verifyServerSig is the shared check of a token the caller handed over. It
// refuses a request that has an action of its own, in any version: the server
// signs those with the same key, and no other action may sign or accept one.
// Only the actions that take such a request use checkServerSig, after their own
// parse: operator_recovery_proof_open and the recovery key re-issue.
func verifyServerSig(d Deps, token, sig string, version uint, context string) (bool, proto.BaseResponse) {
	if resp, refused := refuseDedicatedRequest(d, token, context); refused {
		return false, resp
	}
	return checkServerSig(d, token, sig, version, context)
}

// dedicatedRequests are the server-signed requests that only their own actions
// take.
var dedicatedRequests = []struct{ domain, name string }{
	{proto.OperatorRecoveryRequestDomain, "an operator recovery proof request"},
	{proto.RecoveryKeyReissueRequestDomain, "a recovery key re-issue request"},
}

func refuseDedicatedRequest(d Deps, token, context string) (proto.BaseResponse, bool) {
	for _, dedicated := range dedicatedRequests {
		if strings.HasPrefix(token, dedicated.domain) {
			d.Logger.Println(context + " refused: the token is " + dedicated.name)
			return errs.CodeResponse(errs.ErrCodeValidation, dedicated.name+" is not accepted by this action"), true
		}
	}
	return proto.BaseResponse{}, false
}

func checkServerSig(d Deps, token, sig string, version uint, context string) (bool, proto.BaseResponse) {
	if err := d.ServerKeyVerifier.Verify(token, sig, version); err != nil {
		d.Logger.Printf("%s server signature verification error: %v", context, err)
		return false, errs.CodeResponse(errs.ErrCodeCryptoFailure, err.Error())
	}
	d.Logger.Println(context + " server signature verification successful")
	return true, proto.BaseResponse{}
}
