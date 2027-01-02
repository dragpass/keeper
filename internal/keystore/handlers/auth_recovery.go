package handlers

import (
	"github.com/awnumar/memguard"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/recoverykey"
	"github.com/dragpass/keeper/internal/keystore/secure"
)

func HandleAuthRecoveryBegin(d Deps, req proto.AuthRecoveryBeginRequest) proto.BaseResponse {
	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}
	if d.RecoveryKeySessions == nil {
		return errs.CodeResponse(errs.ErrCodeInternal, "recovery key session store unavailable")
	}

	keyBytes := []byte(req.RecoveryKey)
	defer secure.Zeroize(keyBytes)

	authSeed, wrapKey, err := recoverykey.Derive(keyBytes, req.Alias, recoverykey.Version)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeValidation, "invalid recovery key")
	}
	secure.Zeroize(wrapKey)

	keyCopy := append([]byte(nil), keyBytes...)
	handle, expiresAt, err := d.RecoveryKeySessions.Open(keyCopy)
	if err != nil {
		secure.Zeroize(keyCopy)
		return errs.CodeResponse(errs.ErrCodeValidation, "invalid recovery key")
	}

	return proto.BaseResponse{Success: true, Data: proto.AuthRecoveryBeginResponseData{
		RecoveryAuthSeed:    authSeed,
		EnteredKeyHandle:    handle,
		EnteredKeyExpiresAt: expiresAt.UnixMilli(),
	}}
}

func HandleAuthRecoveryPrepare(d Deps, req proto.AuthRecoveryPrepareRequest) proto.BaseResponse {
	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}
	if d.RecoveryKeySessions == nil || d.RecoverySessions == nil {
		return errs.CodeResponse(errs.ErrCodeInternal, "recovery session store unavailable")
	}
	challenge, response, ok := acceptAccountChallenge(
		d,
		req.ChallengeToken,
		req.Signature,
		req.ServerKeyVersion,
		"app-first recovery prepare",
	)
	if !ok {
		return response
	}

	// Before the recovery session opens and long before the Keychain is
	// written, so a refused date costs nothing but the call.
	if rotatedAtTooFarAhead(d, req.RotatedAt) {
		return errs.CodeResponse(errs.ErrCodeValidation, "rotated_at is too far in the future")
	}

	enteredKey, response := recoveryKeyHandleBuffer(d, req.EnteredKeyHandle)
	if !response.Success {
		return response
	}
	defer enteredKey.Destroy()

	_, oldWrapKey, err := recoverykey.Derive(enteredKey.Bytes(), req.Alias, uint(req.RecoveryKeyVersion))
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeValidation, "invalid recovery key")
	}
	oldWrapKeyBuffer := memguard.NewBufferFromBytes(oldWrapKey)
	defer oldWrapKeyBuffer.Destroy()

	openResponse := openRecoverySessionWithWrapKey(d, req.WrappedKeeperB64, oldWrapKeyBuffer)
	if !openResponse.Success {
		return openResponse
	}
	openData := openResponse.Data.(proto.RecoverySessionOpenResponseData)
	keepRecoveryHandle := false
	defer func() {
		if !keepRecoveryHandle {
			d.RecoverySessions.Close(openData.RecoveryHandle)
		}
	}()

	signResponse := signRecoveryChallenge(d, challenge, openData.RecoveryHandle)
	if !signResponse.Success {
		return signResponse
	}
	oldSignature := signResponse.Data.(proto.RecoverySignResponseData).Signature

	newRecoveryKey := []byte(req.NewRecoveryKey)
	secure.WipeString(&req.NewRecoveryKey)
	defer secure.Zeroize(newRecoveryKey)
	newAuthSeed, newWrapKey, err := recoverykey.Derive(newRecoveryKey, req.Alias, recoverykey.Version)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeValidation, "invalid new recovery key")
	}
	newWrapKeyBuffer := memguard.NewBufferFromBytes(newWrapKey)
	defer newWrapKeyBuffer.Destroy()

	keypairResponse := generateKeypairWithRecoveryWrapKey(d, newWrapKeyBuffer, recoveryStatementInput{
		accountID: req.AccountID,
		rotatedAt: req.RotatedAt,
		// The handle this composite opened a few lines up. The request
		// surface never carries one, so there is nothing to substitute.
		recoveryHandle: openData.RecoveryHandle,
	})
	if !keypairResponse.Success {
		return keypairResponse
	}
	keypairData := keypairResponse.Data.(proto.GenerateKeypairWithRecoveryWrapResponseData)

	d.RecoveryKeySessions.Close(req.EnteredKeyHandle)
	keepRecoveryHandle = true
	return proto.BaseResponse{Success: true, Data: proto.AuthRecoveryPrepareResponseData{
		OldChallengeSignature:     oldSignature,
		RecoveryHandle:            openData.RecoveryHandle,
		RecoveryExpiresAt:         openData.ExpiresAtMs,
		NewPublicKey:              keypairData.PublicKey,
		NewEncryptionPublicKey:    keypairData.EncryptionPublicKey,
		NewEncryptionKeySignature: keypairData.EncryptionKeySignature,
		NewEncryptionKeyAlg:       string(crypto.AccountEncryptionKey.Algorithm()),
		NewRecoveryAuthSeed:       newAuthSeed,
		NewWrappedKeeper:          keypairData.WrappedKeeper,
		NewRecoveryKeyVersion:     recoverykey.Version,
		RotationStatement:         keypairData.RotationStatement,
	}}
}

func recoveryKeyHandleBuffer(d Deps, handle string) (*memguard.LockedBuffer, proto.BaseResponse) {
	var key *memguard.LockedBuffer
	if err := d.RecoveryKeySessions.Use(handle, func(raw []byte) error {
		key = memguard.NewBufferFromBytes(append([]byte(nil), raw...))
		return nil
	}); err != nil {
		return nil, sessionUseError(err, "recovery key")
	}
	return key, proto.BaseResponse{Success: true}
}
