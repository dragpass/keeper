package handlers

import (
	"crypto/subtle"
	"errors"

	"github.com/awnumar/memguard"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/recoverykey"
	"github.com/dragpass/keeper/internal/keystore/secure"
)

// The re-issue of an account's recovery key (docs/protocol.md, "Recovery key
// re-issue"). Its answer holds both account private keys under a key the
// caller chose, so nothing here reads one of them before the current RK24
// opened the server's current bundle, or the password was typed into
// `dragpass-keeper account replace-recovery-key`.

// passwordMaxBytes is the longest password personal_dek_bind takes.
const passwordMaxBytes = 4096

// HandleAuthRecoveryReissuePrepare wraps the active private keys under a new
// RK24 and returns only server-storable material.
func HandleAuthRecoveryReissuePrepare(d Deps, req proto.AuthRecoveryReissuePrepareRequest) proto.BaseResponse {
	newKey, currentKey := []byte(req.NewRecoveryKey), []byte(req.CurrentRecoveryKey)
	defer secure.Zeroize(newKey)
	defer secure.Zeroize(currentKey)
	err := req.Validate()
	secure.WipeString(&req.NewRecoveryKey)
	secure.WipeString(&req.CurrentRecoveryKey)
	if err != nil {
		return errs.Response(err)
	}
	request, err := proto.ParseRecoveryKeyReissueRequest(req.ChallengeToken)
	if err != nil {
		return errs.Response(err)
	}
	response := prepareRecoveryKeyReissue(d, req, request, newKey, currentKey)
	d.Logger.Printf("recovery key reissue prepare: basis=%s challenge_id=%s error_code=%q", request.Basis, request.ChallengeID, response.ErrorCode)
	return response
}

// prepareRecoveryKeyReissue keeps the order of docs/protocol.md: the active
// private keys are read last, for wrapping only.
func prepareRecoveryKeyReissue(d Deps, req proto.AuthRecoveryReissuePrepareRequest, request proto.RecoveryKeyReissueRequest, newKey, currentKey []byte) proto.BaseResponse {
	recoveryKeyBasis := request.Basis == proto.RecoveryKeyReissueBasisRecoveryKey
	if !wellFormedRecoveryKey(newKey) {
		return errs.CodeResponse(errs.ErrCodeValidation, "new_recovery_key: invalid recovery key")
	}
	if recoveryKeyBasis && !wellFormedRecoveryKey(currentKey) {
		return errs.CodeResponse(errs.ErrCodeValidation, "current_recovery_key: invalid recovery key")
	}
	account, response, ok := acceptReissueRequest(d, request, req.ChallengeToken, req.Signature, req.ServerKeyVersion, "recovery key reissue prepare")
	if !ok {
		return response
	}

	var currentAuthSeed, dekCommitment string
	if recoveryKeyBasis {
		if proto.RecoveryWrappedKeeperHash(req.WrappedKeeperB64) != request.WrappedKeyHash {
			return errs.CodeResponse(errs.ErrCodeValidation, "wrapped_keeper_b64: is not the wrapped key the request names")
		}
		if currentAuthSeed, dekCommitment, response, ok = proveCurrentRecoveryKey(d, request, account.alias, currentKey, req.WrappedKeeperB64); !ok {
			return response
		}
	} else {
		var err error
		if dekCommitment, err = keychain.GetPersonalDEKCommitment(d.Store, request.AccountID); err != nil {
			return dekCommitmentUnavailable()
		}
	}
	authSeed, wrapKey, err := recoverykey.Derive(newKey, account.alias, recoverykey.Version)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeValidation, "new_recovery_key: invalid recovery key")
	}
	defer secure.Zeroize(wrapKey)
	// Taken last and whatever follows, so one confirmation gives the keys at
	// most once.
	if !recoveryKeyBasis && (d.RecoveryReissueConfirmations == nil || !d.RecoveryReissueConfirmations.consume(req.ChallengeToken, d.Now())) {
		return reissueNotConfirmed()
	}

	wrappedKeeper, keyProof, response := wrapActiveKeysWithProof(d, request, wrapKey, authSeed, recoverykey.Version, dekCommitment)
	if !response.Success {
		return response
	}
	return proto.BaseResponse{Success: true, Data: proto.AuthRecoveryReissuePrepareResponseData{
		RecoveryAuthSeed:        authSeed,
		RecoveryWrappedKeeper:   wrappedKeeper,
		RecoveryKeyVersion:      recoverykey.Version,
		KeyProofSignature:       keyProof,
		CurrentRecoveryAuthSeed: currentAuthSeed,
	}}
}

func wellFormedRecoveryKey(typed []byte) bool {
	normalized, err := recoverykey.Normalize(typed)
	secure.Zeroize(normalized)
	return err == nil
}

// acceptReissueRequest is the part both bases and both actions share: no
// account key may be staged, and the request must be the server's, current,
// and for the account and the account key of this device.
func acceptReissueRequest(d Deps, request proto.RecoveryKeyReissueRequest, token, signature string, version uint, context string) (signedInAccount, proto.BaseResponse, bool) {
	if response, staged := refuseWhileAccountKeysAreStaged(d); staged {
		return signedInAccount{}, response, false
	}
	if ok, response := checkServerSig(d, token, signature, version, context); !ok {
		return signedInAccount{}, response, false
	}
	if response, ok := requestIsCurrent(d, request.IssuedAt, request.ExpiresAt); !ok {
		return signedInAccount{}, response, false
	}
	return signedInAccountWithKey(d, request.AccountID, request.AccountKeyFingerprint)
}

func refuseWhileAccountKeysAreStaged(d Deps) (proto.BaseResponse, bool) {
	// While a recovery is staged the active key is not the account's key any
	// more (the server may already hold the staged one), so a reissue would
	// hand the server the wrong private key under the new RK24.
	if staged, err := keychain.HasPendingRecoveryKeypair(d.Store); err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "failed to read the recovery state"), true
	} else if staged {
		return errs.CodeResponse(errs.ErrCodeAccountKeyStaged, "a recovery is not complete on this device"), true
	}
	// A signup the server accepted but save_session_code never promoted: the
	// sign-in promotes it, and only then is there an active key to wrap. A
	// rotation the server may already have completed: the active key may be the
	// account's previous key, and the App resumes or drops the rotation first.
	// Both use one staging area. The DEK a signup stages tells them apart: it
	// stays until the promotion is finished, while the active public key is
	// already there when a promotion stopped before its last item.
	_, err := keychain.GetPendingPrivateKey(d.Store)
	if errors.Is(err, keychain.ErrSecretNotFound) {
		return proto.BaseResponse{}, false
	}
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "failed to read the staged account keys"), true
	}
	_, err = keychain.GetPendingSignupDeviceWrappedDEK(d.Store)
	if err == nil {
		return errs.CodeResponse(errs.ErrCodeAccountKeyStaged, "a signup is not complete on this device"), true
	}
	if !errors.Is(err, keychain.ErrSecretNotFound) {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "failed to read the signup state"), true
	}
	return errs.CodeResponse(errs.ErrCodeAccountKeyRotationPending, "a key rotation is not complete on this device"), true
}

var errOtherKeysInBundle = errors.New("the bundle holds other keys")

// proveCurrentRecoveryKey opens the stored bundle with the typed RK24 and
// returns that key's auth seed and the bundle's personal DEK commitment, which
// the new bundle carries on. The server's signature names the bundle; the
// keys inside are compared as well, so a caller that wrapped a bundle of its
// own gets nothing even with a request signed for it.
//
// The comparison needs only the public halves of the active keys: the parser
// takes a private key only when it belongs to its public half. After an
// account key rotation Keeper does not have the former keys any more, and the
// signing key must be the one the request names.
func proveCurrentRecoveryKey(d Deps, request proto.RecoveryKeyReissueRequest, alias string, typed []byte, wrappedB64 string) (authSeed, dekCommitment string, response proto.BaseResponse, ok bool) {
	active, err := keychain.GetActivePublicKeys(d.Store)
	if err != nil {
		return "", "", activeKeyFailure(err, errs.CodeResponse(errs.ErrCodeStorageFailure, "failed to read the account keys")), false
	}
	mismatch := errs.CodeResponse(errs.ErrCodeRecoveryKeyMismatch, "this is not the account's current recovery key")
	authSeed, wrapKey, err := recoverykey.Derive(typed, alias, request.RecoveryKeyVersion)
	if err != nil {
		return "", "", mismatch, false
	}
	defer secure.Zeroize(wrapKey)
	bundle, err := crypto.AESGCMDecryptBase64(wrapKey, wrappedB64)
	if err != nil {
		return "", "", mismatch, false
	}
	defer secure.Zeroize(bundle)
	if err := useRecoveryBundle(bundle, func(signingPrivate, encryptionPrivate *memguard.LockedBuffer, commitment string) error {
		signing, err := crypto.AccountSigningKey.ParsePrivateBytes(signingPrivate.Bytes())
		if err != nil {
			return err
		}
		defer signing.Wipe()
		encryption, err := crypto.AccountEncryptionKey.ParsePrivateBytes(encryptionPrivate.Bytes())
		if err != nil {
			return err
		}
		defer encryption.Wipe()
		signingPEM, err := crypto.PublicKeyToPEM(signing.Public())
		if err != nil {
			return err
		}
		if crypto.AccountKeyFingerprint([]byte(signingPEM)) != request.BundleKeyFingerprint {
			return errOtherKeysInBundle
		}
		if request.BundleHoldsTheActiveKeys() && !(signing.Public().Equal(active.Signing) && encryption.Public().Equal(active.Encryption)) {
			return errOtherKeysInBundle
		}
		dekCommitment = commitment
		return nil
	}); err != nil {
		return "", "", mismatch, false
	}
	// The same account has one personal DEK, so this device's own record, when
	// it has one, says the same.
	own, err := keychain.GetPersonalDEKCommitment(d.Store, request.AccountID)
	if err != nil && !errors.Is(err, keychain.ErrSecretNotFound) {
		return "", "", dekCommitmentUnavailable(), false
	}
	if err == nil && own != dekCommitment {
		return "", "", mismatch, false
	}
	return authSeed, dekCommitment, proto.BaseResponse{}, true
}

// wrapActiveKeysWithProof wraps the active signing and encryption private
// keys with wrapKey as one recovery bundle and signs
// RecoveryKeyReissueCanonical with the signing key, read once, so the proof is
// from the key that was wrapped. The keys themselves are unchanged; only the
// wrap key is swapped, which is what an RK24 re-issue needs.
func wrapActiveKeysWithProof(d Deps, request proto.RecoveryKeyReissueRequest, wrapKey []byte, authSeed string, version uint, dekCommitment string) (string, string, proto.BaseResponse) {
	signingPrivate, err := getSigningPrivateKeySecure(d.Store)
	if err != nil {
		d.Logger.Printf("wrap active keys error: signing key: %v", err)
		return "", "", activeKeyFailure(err, errs.CodeResponse(errs.ErrCodeStorageFailure,
			"active signing key not readable in keychain: "+err.Error()))
	}
	defer signingPrivate.Destroy()
	encryptionPrivate, err := getEncryptionPrivateKeySecure(d.Store)
	if err != nil {
		d.Logger.Printf("wrap active keys error: encryption key: %v", err)
		return "", "", activeKeyFailure(err, errs.CodeResponse(errs.ErrCodeStorageFailure,
			"active encryption key not readable in keychain: "+err.Error()))
	}
	defer encryptionPrivate.Destroy()

	wrappedB64, err := wrapRecoveryBundle(d, wrapKey, signingPrivate, encryptionPrivate, dekCommitment)
	if err != nil {
		d.Logger.Printf("wrap active keys error: %v", err)
		return "", "", errs.CodeResponse(errs.ErrCodeCryptoFailure,
			"wrapping the account keys failed: "+err.Error())
	}
	proof, err := signDataSecure(signingPrivate, proto.RecoveryKeyReissueCanonical(request, version, authSeed, wrappedB64))
	if err != nil {
		return "", "", errs.CodeResponse(errs.ErrCodeCryptoFailure, "recovery key proof signature failed")
	}
	return wrappedB64, proof, proto.BaseResponse{Success: true}
}

// HandleAuthRecoveryReissueConfirmationOpen checks a request of the password
// basis and keeps it, in memory, as the one the command will show.
func HandleAuthRecoveryReissueConfirmationOpen(d Deps, req proto.RecoveryReissueConfirmationOpenRequest) proto.BaseResponse {
	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}
	if d.RecoveryReissueConfirmations == nil {
		return reissueConfirmationStoreMissing()
	}
	request, err := proto.ParseRecoveryKeyReissueRequest(req.ChallengeToken)
	if err != nil {
		return errs.Response(err)
	}
	if _, response, ok := acceptReissueRequest(d, request, req.ChallengeToken, req.Signature, req.ServerKeyVersion, "recovery key reissue confirmation open"); !ok {
		return response
	}
	if err := d.RecoveryReissueConfirmations.open(req.ChallengeToken, request, req.EncryptedDEKB64, d.Now()); err != nil {
		return errs.CodeResponse(errs.ErrCodeValidation, err.Error())
	}
	d.Logger.Printf("recovery key reissue confirmation open: challenge_id=%s", request.ChallengeID)
	return proto.BaseResponse{Success: true, Data: proto.RecoveryReissueConfirmationOpenResponseData{ExpiresAtMs: request.ExpiresAt * 1000}}
}

// HandleAuthRecoveryReissueConfirmationResult reports the state of a request.
// It does not use a confirmation up: only the prepare does.
func HandleAuthRecoveryReissueConfirmationResult(d Deps, req proto.RecoveryReissueConfirmationResultRequest) proto.BaseResponse {
	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}
	if d.RecoveryReissueConfirmations == nil {
		return reissueConfirmationStoreMissing()
	}
	entry, found := d.RecoveryReissueConfirmations.peek(req.ChallengeID, d.Now())
	if !found {
		return reissueConfirmationNotOpen()
	}
	if _, response, ok := signedInAccountWithKey(d, entry.request.AccountID, entry.request.AccountKeyFingerprint); !ok {
		return response
	}
	return proto.BaseResponse{Success: true, Data: proto.RecoveryReissueConfirmationResultResponseData{State: entry.state}}
}

// HandleAccountCommand serves `dragpass-keeper account replace-recovery-key`.
func HandleAccountCommand(d Deps, req proto.AccountCommandRequest) proto.BaseResponse {
	// Takes the typed bytes over and wipes the source, whatever the operation.
	password := memguard.NewBufferFromBytes(req.Password)
	defer password.Destroy()
	if d.RecoveryReissueConfirmations == nil {
		return reissueConfirmationStoreMissing()
	}
	switch req.Op {
	case proto.AccountCommandReissueRead:
		entry, found := d.RecoveryReissueConfirmations.waiting(d.Now())
		if !found {
			return reissueConfirmationNotOpen()
		}
		account, response, ok := signedInAccountWithKey(d, entry.request.AccountID, entry.request.AccountKeyFingerprint)
		if !ok {
			return response
		}
		return proto.BaseResponse{Success: true, Data: proto.AccountCommandReissueReadData{ChallengeToken: entry.token, Alias: account.alias, ReplacedOpenedAt: entry.replacedOpenedAt}}
	case proto.AccountCommandReissueCancel:
		if !d.RecoveryReissueConfirmations.cancel(req.ChallengeID, d.Now()) {
			return reissueConfirmationNotOpen()
		}
		d.Logger.Printf("recovery key reissue confirmation cancelled: challenge_id=%s", req.ChallengeID)
		return proto.BaseResponse{Success: true}
	case proto.AccountCommandReissueConfirm:
		return confirmRecoveryKeyReissue(d, req.ChallengeID, password)
	default:
		return errs.CodeResponse(errs.ErrCodeValidation, "unknown account command operation")
	}
}

// confirmRecoveryKeyReissue checks the password here and not in the command,
// which this process cannot tell from another program that holds the local
// secret.
func confirmRecoveryKeyReissue(d Deps, challengeID string, password *memguard.LockedBuffer) proto.BaseResponse {
	entry, found := d.RecoveryReissueConfirmations.waiting(d.Now())
	if !found || entry.request.ChallengeID != challengeID {
		return reissueConfirmationNotOpen()
	}
	if _, response, ok := signedInAccountWithKey(d, entry.request.AccountID, entry.request.AccountKeyFingerprint); !ok {
		return response
	}
	// Before the password is tried: a device that cannot compare costs no try.
	commitment, err := keychain.GetPersonalDEKCommitment(d.Store, entry.request.AccountID)
	if err != nil {
		return dekCommitmentUnavailable()
	}
	matches := passwordOpensAccountDEK(entry.encryptedDEK, password, entry.request.AccountID, commitment)
	triesLeft, open := d.RecoveryReissueConfirmations.tried(challengeID, matches, d.Now())
	if !open {
		return reissueConfirmationNotOpen()
	}
	d.Logger.Printf("recovery key reissue confirmation: challenge_id=%s confirmed=%t", challengeID, matches)
	return proto.BaseResponse{Success: true, Data: proto.AccountCommandReissueConfirmData{Confirmed: matches, TriesLeft: triesLeft}}
}

// passwordOpensAccountDEK reports whether the password opens the server's wrap
// and the DEK inside is the account's. Anybody with a session can store a wrap
// of their own, and anybody who can call Keeper can try to put its DEK into
// this device's slot, so the comparison is with the commitment and not with
// the slot.
func passwordOpensAccountDEK(encryptedDEKB64 string, password *memguard.LockedBuffer, accountID, commitment string) bool {
	if password.Size() == 0 || password.Size() > passwordMaxBytes {
		return false
	}
	dek, response := openPasswordWrappedDEK(encryptedDEKB64, password)
	if !response.Success {
		return false
	}
	defer secure.Zeroize(dek)
	return subtle.ConstantTimeCompare([]byte(keychain.PersonalDEKCommitment(accountID, dek)), []byte(commitment)) == 1
}

// dekCommitmentUnavailable: unreadable, or this device never got it. Either
// way nothing can be compared and no complete bundle can be made.
func dekCommitmentUnavailable() proto.BaseResponse {
	return errs.CodeResponse(errs.ErrCodeStorageFailure, "the record of the account's personal key is not readable on this device")
}

func reissueNotConfirmed() proto.BaseResponse {
	return errs.CodeResponse(errs.ErrCodeNotFound, "the request was not confirmed with the password")
}

func reissueConfirmationNotOpen() proto.BaseResponse {
	return errs.CodeResponse(errs.ErrCodeNotFound, "no such recovery key re-issue request is open")
}

func reissueConfirmationStoreMissing() proto.BaseResponse {
	return errs.CodeResponse(errs.ErrCodeInternal, "recovery key re-issue confirmation store unavailable")
}
