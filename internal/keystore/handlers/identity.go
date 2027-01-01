// identity.go — public-key retrieval handlers.
// HandleGetPublicKey / HandleGetServerPublicKey — two actions routed by the
// dispatcher.
//
// The signing handlers (HandleSignAliasWithTimestamp /
// HandleSignChallengeToken) live in identity_sign.go.

package handlers

import (
	"errors"

	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// HandleGetPublicKey returns the account's signing public key, its identity.
func HandleGetPublicKey(d Deps, req proto.GetPublicKeyRequest) proto.BaseResponse {
	d.Logger.Println("public key retrieval request processing...")
	publicKeyPEM, err := keychain.GetPublicKey(d.Store)
	if err != nil {
		d.Logger.Printf("public key retrieval error: %v", err)
		return errs.Response(err) // ErrSecretNotFound → not_found
	}
	d.Logger.Println("public key retrieval successful")
	return proto.BaseResponse{Success: true, Data: proto.GetPublicKeyResponseData{PublicKey: publicKeyPEM}}
}

// HandleGetServerPublicKey handles server public key retrieval requests.
func HandleGetServerPublicKey(d Deps, req proto.GetServerPublicKeyRequest) proto.BaseResponse {
	d.Logger.Println("server public key retrieval request processing...")
	serverPublicKeyPEM, err := keychain.ResolveServerPublicKey(d.Store, 0, d.Now())
	if err != nil {
		d.Logger.Printf("server public key retrieval error: %v", err)
		switch {
		case errors.Is(err, keychain.ErrServerKeyNotValidAtThisTime), errors.Is(err, keychain.ErrServerKeySlotMismatch):
			return errs.CodeResponse(errs.ErrCodeCryptoFailure, err.Error())
		case errors.Is(err, keychain.ErrServerKeySetRecordCorrupt):
			return errs.CodeResponse(errs.ErrCodeStorageFailure, err.Error())
		}
		return errs.Response(err) // ErrServerKeyVersionNotFound → not_found
	}
	d.Logger.Println("server public key retrieval successful")
	return proto.BaseResponse{Success: true, Data: proto.GetServerPublicKeyResponseData{PublicKey: serverPublicKeyPEM}}
}
