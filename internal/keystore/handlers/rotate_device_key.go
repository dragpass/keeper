// rotate_device_key.go — voluntary DeviceKey rotation composite action.

package handlers

import (
	"encoding/base64"
	"errors"
	"github.com/dragpass/keeper/internal/keystore/crypto"

	"github.com/awnumar/memguard"

	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/secure"
)

// HandleRotateDeviceKey is the voluntary DeviceKey rotation composite action.
//
// Steps:
//  1. take the current device-wrapped DEK (iv(12) || ciphertext(>=32+16)):
//     the caller's, or when it sent none, the personal_device_wrapped_dek slot
//  2. fetch OLD deviceKey from the Keychain (memguard)
//  3. unwrap with OLD deviceKey → raw 32B personal DEK (memguard)
//  4. generate new 32B deviceKey (memguard)
//  5. AES-GCM wrap raw DEK with the new deviceKey → new wrap bytes
//  6. commit the new deviceKey and wrapped DEK (the slot) behind a recovery journal
//  7. zeroize all plaintext buffers, return the response
func HandleRotateDeviceKey(d Deps, req proto.RotateDeviceKeyRequest) proto.BaseResponse {
	d.Logger.Println("rotate_device_key request processing...")

	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}

	// 1) current wrap
	currentWrapped, fromSlot, resp, ok := deviceWrappedDEK(d, req.DeviceWrappedDEKB64)
	if !ok {
		return resp
	}
	// A slot value that does not open is this Keeper's own state gone bad,
	// not a bad request.
	inputFailure := func(code errs.ErrorCode, msg string) proto.BaseResponse {
		if fromSlot {
			return errs.CodeResponse(errs.ErrCodeStorageFailure, "stored personal DEK is unreadable: "+msg)
		}
		return errs.CodeResponse(code, msg)
	}
	rawWrapped, err := base64.StdEncoding.DecodeString(currentWrapped)
	if err != nil {
		return inputFailure(errs.ErrCodeValidation, "failed to decode device_wrapped_dek_b64: "+err.Error())
	}
	if len(rawWrapped) < 12+32+16 { // iv + 32B DEK + GCM tag
		return inputFailure(errs.ErrCodeValidation, "device_wrapped_dek_b64 too short")
	}

	// 2) fetch OLD deviceKey
	oldDeviceKey, err := loadDeviceKeyFromKeychain(d.Store)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, err.Error())
	}
	oldBuf := memguard.NewBufferFromBytes(oldDeviceKey)
	defer oldBuf.Destroy()

	// 3) unwrap with OLD
	dek, err := unwrapDeviceWrappedDEK(oldBuf.Bytes(), currentWrapped)
	if err != nil {
		return inputFailure(errs.ErrCodeCryptoFailure, "unwrap with old device key failed: "+err.Error())
	}
	defer secure.Zeroize(dek)
	if len(dek) != 32 {
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "unwrapped dek must be 32 bytes")
	}
	if response, ok := accountPersonalDEK(d, dek); !ok {
		return response
	}

	// 4) generate new 32B deviceKey
	newDeviceKey := make([]byte, 32)
	if err := d.FillRandom(newDeviceKey); err != nil {
		return errs.CodeResponse(errs.ErrCodeInternal, "failed to generate new device key: "+err.Error())
	}
	newBuf := memguard.NewBufferFromBytes(newDeviceKey)
	defer newBuf.Destroy()

	// 5) wrap with new deviceKey
	newWrappedB64, err := crypto.AESGCMEncryptBase64(d.Random(), newBuf.Bytes(), dek)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "wrap with new device key failed: "+err.Error())
	}

	// Sanity: the new wrap must not be unwrappable with OLD.
	if _, oldOpenErr := unwrapDeviceWrappedDEK(oldBuf.Bytes(), newWrappedB64); oldOpenErr == nil {
		return errs.CodeResponse(errs.ErrCodeInternal, errors.New("internal: new wrap unexpectedly opens with old device key").Error())
	}

	// 6) commit both Keychain slots behind a recovery journal.
	if err := keychain.CommitPersonalKeyBundleRotation(
		d.Store,
		base64.StdEncoding.EncodeToString(oldBuf.Bytes()),
		currentWrapped,
		base64.StdEncoding.EncodeToString(newBuf.Bytes()),
		newWrappedB64,
	); err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "failed to commit personal key rotation: "+err.Error())
	}

	d.Logger.Println("rotate_device_key successful")
	return proto.BaseResponse{Success: true, Data: proto.RotateDeviceKeyResponseData{
		DeviceWrappedDEKB64: newWrappedB64,
	}}
}
