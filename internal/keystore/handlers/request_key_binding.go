package handlers

import (
	"encoding/base64"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// HandleRequestKeyBinding authenticates keys already held by this Keeper.
// The paired caller supplies only the login generation it observed.
func HandleRequestKeyBinding(d Deps, request proto.ArchiveLoginScope) proto.BaseResponse {
	if err := request.AppLogin.Validate(); err != nil {
		return errs.Response(err)
	}
	d.ArchiveRequestLogin = &request.AppLogin
	return underStageLock(d.Store, func() proto.BaseResponse {
		owner, err := currentStageOwner(d)
		if err != nil {
			return archiveOwnerRefusal(err)
		}
		// An absent key is not_found, as for every reader of the request
		// key; only a read that failed is a storage failure (lv205).
		pub, absent, err := readRequestKeyItem(d.Store, keychain.GetRequestSigningPublicKey)
		if err != nil {
			return errs.CodeResponse(errs.ErrCodeStorageFailure, "request key is unavailable")
		}
		if absent {
			// No key at all is not_found. A private key without its
			// public key is a damaged pair, which sign_request answers
			// as a storage failure; so does a private key that cannot
			// be read.
			if _, noPrivate, err := readRequestKeyItem(d.Store, keychain.GetRequestSigningPrivateKey); err != nil || !noPrivate {
				return errs.CodeResponse(errs.ErrCodeStorageFailure, "request key is unavailable")
			}
			return errs.CodeResponse(errs.ErrCodeNotFound, "valid request key required")
		}
		raw, err := base64.StdEncoding.DecodeString(pub)
		if err != nil || !crypto.RequestKey.ValidPublicKey(raw) || base64.StdEncoding.EncodeToString(raw) != pub {
			return errs.CodeResponse(errs.ErrCodeNotFound, "valid request key required")
		}
		binding := proto.RequestKeyBinding{AccountID: owner.account, DeviceID: owner.device, PublicKey: pub}
		payload, err := binding.Canonical()
		if err != nil {
			return errs.Response(err)
		}
		possession := signRequestCanonical(d, payload)
		if !possession.Success {
			return possession
		}
		proof, err := base64.StdEncoding.DecodeString(possession.Data.(proto.SignRequestResponseData).Signature)
		if err != nil || crypto.RequestKey.Verify(raw, []byte(payload), proof) != nil {
			return errs.CodeResponse(errs.ErrCodeCryptoFailure, "request key pair is inconsistent")
		}
		accountKey, err := getSigningPrivateKeySecure(d.Store)
		if err != nil {
			return activeKeyFailure(err, errs.CodeResponse(errs.ErrCodeNotFound, "account key required"))
		}
		defer accountKey.Destroy()
		signature, err := signDataSecure(accountKey, payload)
		if err != nil {
			return errs.CodeResponse(errs.ErrCodeCryptoFailure, "device key binding signing failed")
		}
		current, err := currentStageOwner(d)
		if err != nil {
			return archiveOwnerRefusal(err)
		}
		if current != owner {
			return archiveOwnerRefusal(errArchiveSessionLogin)
		}
		binding.AccountBindingSignature = signature
		return proto.BaseResponse{Success: true, Data: binding}
	})
}
