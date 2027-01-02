// Personal DEK post-authentication handlers.

package handlers

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"github.com/dragpass/keeper/internal/keystore/crypto"

	"github.com/awnumar/memguard"
	"golang.org/x/crypto/pbkdf2"

	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/secure"
)

// HandleDEKUnwrapAndEncrypt is the AAD-free personal drag seal. A token it made
// could not be opened (its expiry is unauthenticated), so it is refused; use
// dek_unwrap_and_encrypt_bound (bound_token.go).
func HandleDEKUnwrapAndEncrypt(d Deps, _ proto.DEKUnwrapAndEncryptRequest) proto.BaseResponse {
	return legacyTokenRefused(d, "dek unwrap and encrypt")
}

// HandleDEKRotateToDeviceKey is the login flow's password→device rewrap.
func HandleDEKRotateToDeviceKey(d Deps, req proto.DEKRotateToDeviceKeyRequest) proto.BaseResponse {
	d.Logger.Println("dek rotate to device key request processing...")

	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}

	// protect password
	password := req.Password
	pwBuf := memguard.NewBufferFromBytes([]byte(password))
	secure.WipeString(&password)
	secure.WipeString(&req.Password)
	defer pwBuf.Destroy()
	return rotateDEKToDeviceKey(d, req.EncryptedDEKB64, pwBuf)
}

func rotateDEKToDeviceKey(d Deps, encryptedDEKB64 string, pwBuf *memguard.LockedBuffer) proto.BaseResponse {
	dek, response := openPasswordWrappedDEK(encryptedDEKB64, pwBuf)
	if !response.Success {
		return response
	}
	defer secure.Zeroize(dek)
	// Before the device key below is made, so that a refusal writes nothing.
	if response, ok := accountPersonalDEK(d, dek); !ok {
		return response
	}

	// A device that got the account through an App recovery never ran signup
	// and has no device key yet. Minted only after the password opened the
	// DEK, so a wrong password leaves the Keychain untouched.
	if _, response := ensureDeviceKey(d); !response.Success {
		return response
	}
	// The device key is read, never accepted via the IPC payload, and read
	// in the same keychain lock hold as the slot write.
	var sealErr error
	devWrapped, err := keychain.SealPersonalDeviceWrappedDEK(d.Store, func(deviceKeyB64 string) (string, error) {
		deviceKey, err := decodeDeviceKey(deviceKeyB64)
		if err != nil {
			return "", err
		}
		deviceKeyBuf := memguard.NewBufferFromBytes(deviceKey)
		defer deviceKeyBuf.Destroy()
		// Again under the lock of the write: another Keeper process may have
		// promoted a signup or a recovery since.
		if err := keychain.CheckPersonalDEK(d.Store, dek); err != nil {
			return "", err
		}
		wrapped, err := crypto.AESGCMEncryptBase64(d.Random(), deviceKeyBuf.Bytes(), dek)
		if err != nil {
			sealErr = err
		}
		return wrapped, err
	})
	if sealErr != nil {
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "device wrap failed: "+sealErr.Error())
	}
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "failed to save personal DEK: "+err.Error())
	}

	d.Logger.Println("dek rotate to device key successful")
	return proto.BaseResponse{Success: true, Data: proto.DEKRotateToDeviceKeyResponseData{
		DeviceWrappedDEKB64: devWrapped,
	}}
}

// accountPersonalDEK refuses a DEK that is not the account's (keychain,
// PersonalDEKCommitment). Every action that puts a DEK into this device's
// slot, or wraps one for a password or a new device key, asks it.
func accountPersonalDEK(d Deps, dek []byte) (proto.BaseResponse, bool) {
	err := keychain.CheckPersonalDEK(d.Store, dek)
	if errors.Is(err, keychain.ErrPersonalDEKMismatch) {
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, err.Error()), false
	}
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "failed to read the personal key commitment"), false
	}
	return proto.BaseResponse{}, true
}

// openPasswordWrappedDEK unwraps the server's password-wrapped DEK
// (salt(16) || iv(12) || ciphertext_with_tag). The caller zeroizes the DEK.
func openPasswordWrappedDEK(encryptedDEKB64 string, pwBuf *memguard.LockedBuffer) ([]byte, proto.BaseResponse) {
	raw, err := base64.StdEncoding.DecodeString(encryptedDEKB64)
	if err != nil {
		return nil, errs.CodeResponse(errs.ErrCodeValidation, "failed to decode encrypted_dek_b64: "+err.Error())
	}
	if len(raw) < dekSaltLength+12+16 { // salt + iv + min GCM tag
		return nil, errs.CodeResponse(errs.ErrCodeValidation, "encrypted_dek too short")
	}
	salt := raw[:dekSaltLength]
	iv := raw[dekSaltLength : dekSaltLength+12]
	ciphertext := raw[dekSaltLength+12:]

	kek := pbkdf2.Key(pwBuf.Bytes(), salt, dekPBKDF2Iterations, dekKEKLength, sha256.New)
	defer secure.Zeroize(kek)

	dek, err := crypto.OpenAESGCM(kek, iv, ciphertext, nil)
	if err != nil {
		return nil, errs.CodeResponse(errs.ErrCodeCryptoFailure, "decrypt failed (wrong password?): "+err.Error())
	}
	if len(dek) != 32 {
		secure.Zeroize(dek)
		return nil, errs.CodeResponse(errs.ErrCodeCryptoFailure, "unwrapped dek must be 32 bytes")
	}
	return dek, proto.BaseResponse{Success: true}
}

// HandleDEKRotateToNewPassword — Master password change.
//
// device-wrapped DEK (raw Base64 decoded from deviceMaster) → unwrap with
// deviceKey → DEK → wrap with PBKDF2 of new password → returns new Base64
// for updating the server's `accounts.encrypted_dek`. deviceMaster itself is
// unchanged (deviceKey stays).
//
// Security: called only from Native Messaging. The caller (Extension
// background) confirms user intent before invoking. Old password verification
// happens at a separate surface (server-side password-wrap match comparison)
// — this handler only provides the mechanism.
func HandleDEKRotateToNewPassword(d Deps, req proto.DEKRotateToNewPasswordRequest) proto.BaseResponse {
	d.Logger.Println("dek rotate to new password request processing...")

	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}

	newPwd := req.NewPassword
	pwBuf := memguard.NewBufferFromBytes([]byte(newPwd))
	secure.WipeString(&newPwd)
	secure.WipeString(&req.NewPassword)
	defer pwBuf.Destroy()

	encryptedDEK, _, resp, ok := deviceWrappedDEK(d, req.EncryptedDEKB64)
	if !ok {
		return resp
	}

	deviceKey, err := loadDeviceKeyFromKeychain(d.Store)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, err.Error())
	}
	defer secure.Zeroize(deviceKey)

	dek, err := unwrapDeviceWrappedDEK(deviceKey, encryptedDEK)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeCryptoFailure,
			"unwrap device-wrapped DEK failed: "+err.Error())
	}
	defer secure.Zeroize(dek)
	if response, ok := accountPersonalDEK(d, dek); !ok {
		return response
	}

	salt := make([]byte, dekSaltLength)
	if err := d.FillRandom(salt); err != nil {
		return errs.CodeResponse(errs.ErrCodeInternal, "failed to generate salt: "+err.Error())
	}
	kek := pbkdf2.Key(pwBuf.Bytes(), salt, dekPBKDF2Iterations, dekKEKLength, sha256.New)
	defer secure.Zeroize(kek)

	iv, ciphertext, err := crypto.SealAESGCM(d.Random(), kek, dek, nil)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "wrap dek failed: "+err.Error())
	}

	// Same format as the server's `accounts.encrypted_dek`: salt(16) || iv(12) || ciphertext.
	out := make([]byte, 0, len(salt)+len(iv)+len(ciphertext))
	out = append(out, salt...)
	out = append(out, iv...)
	out = append(out, ciphertext...)

	d.Logger.Println("dek rotate to new password successful")
	return proto.BaseResponse{Success: true, Data: proto.DEKRotateToNewPasswordResponseData{
		EncryptedDEKB64: base64.StdEncoding.EncodeToString(out),
	}}
}
