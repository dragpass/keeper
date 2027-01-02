package handlers

import (
	"unicode/utf8"

	"github.com/awnumar/memguard"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/recoverykey"
	"github.com/dragpass/keeper/internal/keystore/secure"
)

const signupPasswordMinLength = 12

// HandleAuthSignupPrepare performs all signup operations that depend on the
// password or RK24. Native Messaging carries secret inputs into Keeper and
// returns only encrypted or public material.
func HandleAuthSignupPrepare(d Deps, req proto.AuthSignupPrepareRequest) proto.BaseResponse {
	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}
	// Every check runs before any write. A refused signup (a registered
	// device, a bad password or recovery key, another signup already staged)
	// leaves the keyring as it was; the new account keys and DEK are written to
	// pending slots only, and save_session_code promotes them once the server
	// accepted the signup. The staged-signup check and the staging cannot
	// interleave with another request in this process: every handler runs
	// under App.requestMu (app.go).
	if response := signupAllowed(d); !response.Success {
		secure.WipeString(&req.Password)
		secure.WipeString(&req.RecoveryKey)
		return response
	}
	if req.Password == "" {
		return errs.CodeResponse(errs.ErrCodeValidation, "password is required in the app")
	}
	if utf8.RuneCountInString(req.Password) < signupPasswordMinLength {
		secure.WipeString(&req.Password)
		return errs.CodeResponse(errs.ErrCodeValidation, "password must be at least 12 characters")
	}
	passwordBuffer := memguard.NewBufferFromBytes([]byte(req.Password))
	secure.WipeString(&req.Password)
	defer passwordBuffer.Destroy()

	recoveryKeyBytes := []byte(req.RecoveryKey)
	secure.WipeString(&req.RecoveryKey)
	defer secure.Zeroize(recoveryKeyBytes)
	recoveryAuthSeed, wrapKey, err := recoverykey.Derive(recoveryKeyBytes, req.Alias, recoverykey.Version)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeValidation, "invalid recovery key")
	}
	defer secure.Zeroize(wrapKey)
	normalizedRecoveryKey, err := recoverykey.Normalize(recoveryKeyBytes)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeValidation, "invalid recovery key")
	}
	defer secure.Zeroize(normalizedRecoveryKey)

	stagedKeys, staged, err := keychain.StagedSignupKeypair(d.Store)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "failed to read the staged signup")
	}
	if staged {
		// The server may already hold the staged keys, so only the input that
		// staged them may be answered again; anything else must not replace
		// them.
		if !signupInputMatches(d, stagedKeys.SigningPublicKey, req.Alias, normalizedRecoveryKey, passwordBuffer) {
			return errs.CodeResponse(errs.ErrCodeSignupPending, "a signup is already staged on this device")
		}
		return answerStagedSignup(d, req.Alias, stagedKeys, passwordBuffer, recoveryAuthSeed, wrapKey)
	}

	if _, response := ensureDeviceKey(d); !response.Success {
		return response
	}
	accountID, err := newSignupAccountID(d)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeInternal, "failed to generate signup account identity")
	}
	dekData, response := generateAndWrapDual(d, passwordBuffer, keychain.SavePendingSignupDeviceWrappedDEK)
	if !response.Success {
		return response
	}

	keys, err := generateAccountKeys(accountID)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeInternal, "account key generation failed")
	}
	defer keys.destroy()
	// Pending, not active: save_session_code promotes them once the server
	// accepted the signup.
	if err := keychain.StagePendingAccountKeys(d.Store, keys.stored()); err != nil {
		d.Logger.Printf("signup prepare error: staging the account keys failed: %v", err)
		return activeKeyFailure(err, errs.CodeResponse(errs.ErrCodeStorageFailure, "staging the account keys failed: "+err.Error()))
	}
	commitment, response := stagedDEKCommitment(d, accountID, dekData.DeviceWrappedDEKB64)
	if !response.Success {
		return response
	}
	if err := keychain.StagePendingSignupDEKCommitment(d.Store, accountID, keys.signingPublicPEM, commitment); err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "failed to record the personal key of the signup")
	}
	// Written last: a prepare that stops before this leaves a staged key no
	// retry can match, which the App aborts or signs in with.
	record, err := newSignupInputRecord(d, keys.signingPublicPEM, accountID, req.Alias, normalizedRecoveryKey, passwordBuffer)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeInternal, "failed to record the signup input")
	}
	if err := keychain.SavePendingSignupPrepareInput(d.Store, record); err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "failed to record the signup input")
	}

	proof, response := signSignup(d, req.Alias, accountID, keys.signingPublicPEM, keys.signingPrivate, keys.encryptionPrivate, wrapKey, commitment)
	if !response.Success {
		return response
	}
	return proto.BaseResponse{Success: true, Data: proto.AuthSignupPrepareResponseData{
		AccountID:              accountID,
		EnrollmentSignature:    proof.enrollmentSignature,
		PasswordWrappedDEKB64:  dekData.PasswordWrappedDEKB64,
		DeviceWrappedDEKB64:    dekData.DeviceWrappedDEKB64,
		RecoveryAuthSeed:       recoveryAuthSeed,
		RecoveryWrappedKeeper:  proof.wrappedKeeper,
		RecoveryKeyVersion:     recoverykey.Version,
		Signature:              proof.aliasSignature,
		PublicKey:              keys.signingPublicPEM,
		EncryptionPublicKey:    keys.encryptionPublicPEM,
		EncryptionKeySignature: keys.encryptionKeySignature,
		EncryptionKeyAlg:       string(crypto.AccountEncryptionKey.Algorithm()),
	}}
}

// signupProof is what a signup answer carries that is made from the private
// keys: freshly at every answer, so a retry needs nothing stored.
type signupProof struct {
	aliasSignature      string
	enrollmentSignature string
	wrappedKeeper       string
}

func signSignup(
	d Deps, alias, accountID, signingPublicPEM string,
	signingPrivate, encryptionPrivate *memguard.LockedBuffer, wrapKey []byte, dekCommitment string,
) (signupProof, proto.BaseResponse) {
	aliasSignature, err := signDataSecure(signingPrivate, alias)
	if err != nil {
		return signupProof{}, errs.CodeResponse(errs.ErrCodeCryptoFailure, "failed to sign alias")
	}
	enrollmentSignature, err := signDataSecure(signingPrivate,
		proto.AccountKeyEnrollmentCanonical(accountID, crypto.AccountKeyFingerprint([]byte(signingPublicPEM))))
	if err != nil {
		return signupProof{}, errs.CodeResponse(errs.ErrCodeCryptoFailure, "failed to sign the account enrollment")
	}
	wrappedKeeper, err := wrapRecoveryBundle(d, wrapKey, signingPrivate, encryptionPrivate, dekCommitment)
	if err != nil {
		return signupProof{}, errs.CodeResponse(errs.ErrCodeCryptoFailure, "wrapping the account keys for recovery failed")
	}
	return signupProof{aliasSignature, enrollmentSignature, wrappedKeeper}, proto.BaseResponse{Success: true}
}

// signupAllowed refuses a registered device before anything is written.
func signupAllowed(d Deps) proto.BaseResponse {
	_, keyErr := keychain.GetPrivateKey(d.Store)
	_, sessionErr := keychain.GetSessionCode(d.Store)
	switch {
	case keyErr == nil && sessionErr == nil:
		return errs.CodeResponse(errs.ErrCodeValidation, "device already registered. this device has already been registered for signup")
	case keyErr == nil:
		return errs.CodeResponse(errs.ErrCodeInternal, "keypair exists without session. please contact support or use account recovery")
	}
	return proto.BaseResponse{Success: true}
}
