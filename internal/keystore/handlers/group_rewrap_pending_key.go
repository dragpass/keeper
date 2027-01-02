package handlers

import (
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// HandleDEKRewrapToPendingKey wraps to the staged encryption key. The request
// names the staged signing key; the action itself enforces that, including App dispatch calls that did not pass through local RPC.
func HandleDEKRewrapToPendingKey(d Deps, req proto.DEKRewrapForMemberRequest) proto.BaseResponse {
	if err := req.ValidateWrappingAlg(); err != nil {
		return errs.Response(err)
	}
	deny := func() proto.BaseResponse {
		return errs.CodeResponse(errs.ErrCodeNotFound, "Pending key rewrap unavailable")
	}
	if req.Validate() != nil || d.Store == nil || req.OwnerAccountID != "" ||
		req.OtherAccountID != "" || len(req.RotationStatements) != 0 ||
		req.EnrollmentEvidence != nil || req.EncryptionKeyEvidence != nil || req.Decision != nil ||
		req.Operation != "" || req.SourceKind != "" {
		return deny()
	}
	if pendingPrivate, err := keychain.GetPendingPrivateKey(d.Store); err != nil || pendingPrivate == "" {
		return deny()
	}
	pending, err := keychain.GetPendingPublicKeys(d.Store)
	if err != nil {
		return deny()
	}
	target, err := crypto.AccountSigningKey.ParsePublic(req.OtherPublicKey)
	if err != nil || !pending.Signing.Equal(target) {
		return deny()
	}
	return HandleDEKRewrapForMember(d, req)
}
