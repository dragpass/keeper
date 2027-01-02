package handlers

import (
	"errors"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// The checks that the server-signed requests share which name an account, its
// key and a lifetime (the operator recovery proof and the recovery key
// re-issue).

func requestIsCurrent(d Deps, issuedAt, expiresAt int64) (proto.BaseResponse, bool) {
	now := d.Now().Unix()
	if issuedAt > now+proto.DisplayDecisionClockSkewSeconds {
		return errs.CodeResponse(errs.ErrCodeValidation, "the request is dated in the future; check this computer's clock and try again"), false
	}
	if now >= expiresAt {
		return errs.CodeResponse(errs.ErrCodeValidation, "the request has expired"), false
	}
	return proto.BaseResponse{}, true
}

// signedInAccount is the account this device is signed in to. publicKey is
// its account key, which has the fingerprint the request names.
type signedInAccount struct{ alias, publicKey string }

// signedInAccountWithKey checks that accountID is the account this device is
// signed in to and that the account key it holds has the fingerprint. It reads
// no private key.
func signedInAccountWithKey(d Deps, accountID, fingerprint string) (signedInAccount, proto.BaseResponse, bool) {
	binding, found, err := keychain.GetAccountBinding(d.Store)
	if err != nil {
		return signedInAccount{}, errs.CodeResponse(errs.ErrCodeStorageFailure, "failed to read the signed-in account"), false
	}
	if !found || binding.SignedOut || binding.AccountID != accountID {
		return signedInAccount{}, errs.CodeResponse(errs.ErrCodeValidation, "the request is not for the account signed in on this device"), false
	}
	publicKey, err := keychain.GetPublicKey(d.Store)
	if err != nil && !errors.Is(err, keychain.ErrSecretNotFound) {
		return signedInAccount{}, errs.CodeResponse(errs.ErrCodeStorageFailure, "failed to read the account key"), false
	}
	if err != nil || crypto.AccountKeyFingerprint([]byte(publicKey)) != fingerprint {
		return signedInAccount{}, errs.CodeResponse(errs.ErrCodeValidation, "the request is not for the account key on this device"), false
	}
	return signedInAccount{alias: binding.Alias, publicKey: publicKey}, proto.BaseResponse{}, true
}
