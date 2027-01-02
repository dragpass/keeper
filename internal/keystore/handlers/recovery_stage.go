// Handlers that finish or abandon a recovery staged by auth_recovery_prepare.

package handlers

import (
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/secure"
)

// HandleAuthRecoveryAbort drops the staged recovery keypair once the server
// refused the recovery. Idempotent.
func HandleAuthRecoveryAbort(d Deps, req proto.AuthRecoveryAbortRequest) proto.BaseResponse {
	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}
	discarded, err := keychain.DiscardPendingRecoveryKeypair(d.Store, req.NewPublicKey)
	if err != nil {
		return activeKeyFailure(err, errs.CodeResponse(errs.ErrCodeStorageFailure, "failed to discard the staged recovery"))
	}
	return proto.BaseResponse{Success: true, Data: proto.AuthRecoveryAbortResponseData{Discarded: discarded}}
}

// errGrantDidNotOpen — the old key did not open the grant under its label.
var errGrantDidNotOpen = errors.New("RSA-OAEP decrypt failed")

// HandleDEKRewrapWithOldKeyToSelf moves one group DEK grant from the encryption
// key the recovery restored to this Keeper's active one. It refuses while the
// recovery is still staged (the server has not accepted the new key) and when
// the active key is still the recovered one, so the old key cannot be used to
// wrap a grant anywhere but the account's own new key.
func HandleDEKRewrapWithOldKeyToSelf(d Deps, req proto.DEKRewrapWithOldKeyToSelfRequest) proto.BaseResponse {
	if err := req.ValidateWrappingAlg(); err != nil {
		return errs.Response(err)
	}
	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}
	if ok, resp := verifyServerSig(d, req.ChallengeToken, req.Signature, req.ServerKeyVersion, "rewrap to self"); !ok {
		return resp
	}
	staged, err := keychain.HasPendingRecoveryKeypair(d.Store)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "failed to read the recovery state")
	}
	if staged {
		return errs.CodeResponse(errs.ErrCodeValidation, "recovery is not complete: the server has not accepted the new key")
	}
	active, err := keychain.GetActivePublicKeys(d.Store)
	if err != nil {
		return errs.Response(err)
	}
	encrypted, err := base64.StdEncoding.DecodeString(req.EncryptedGroupDEK)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeValidation, "failed to decode encrypted_group_dek")
	}

	errUnrotated := errors.New("the active key is still the key being recovered")
	var rewrapped []byte
	useErr := useRecoveryEncryptionKey(d, req.RecoveryHandle, func(oldKey *crypto.EncryptionPrivateKey) error {
		if oldKey.Public().Equal(active.Encryption) {
			return errUnrotated
		}
		groupDEK, err := unwrapGrant(oldKey, encrypted, req.WrappingAlg, req.GrantContext)
		if err != nil {
			return errGrantDidNotOpen
		}
		defer secure.Zeroize(groupDEK)
		if len(groupDEK) != 32 {
			return fmt.Errorf("unexpected group dek length: %d (want 32)", len(groupDEK))
		}
		rewrapped, err = wrapGrant(active.Encryption, groupDEK, req.GrantContext)
		return err
	})
	if errors.Is(useErr, errUnrotated) {
		return errs.CodeResponse(errs.ErrCodeValidation, errUnrotated.Error())
	}
	if errors.Is(useErr, errGrantDidNotOpen) {
		return grantOpenFailure(req.GrantContext, useErr)
	}
	if useErr != nil {
		return sessionUseError(useErr, "dek rewrap to self")
	}
	d.Logger.Println("dek rewrap to self successful")
	return proto.BaseResponse{Success: true, Data: proto.DEKRewrapWithOldKeyResponseData{
		NewEncryptedGroupDEK: base64.StdEncoding.EncodeToString(rewrapped),
		WrappingAlg:          string(active.Encryption.WrapAlgorithm()),
	}}
}
