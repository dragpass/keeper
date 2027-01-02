// Recovery handlers keep private key material behind opaque session handles.

package handlers

import (
	"encoding/base64"
	"errors"

	"github.com/awnumar/memguard"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/keytransparency"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// HandleRecoverySign signs challenge_token with the old Keeper private key
// during the recovery flow.
//
// Instead of a PEM, takes a `recovery_handle` and signs with the signing key
// of the bundle inside memguard via `RecoverySessionStore.Use`. No private key
// is carried in the IPC payload or resides in the Extension JS heap.
//
// The signature field is the server's signature over challenge_token. The
// Keeper verifies it with the server public key to confirm challenge_token's
// origin (prevents replay/spoof).
func HandleRecoverySign(d Deps, req proto.RecoverySignRequest) proto.BaseResponse {
	d.Logger.Println("recovery sign request processing...")

	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}

	challenge, resp, ok := acceptAccountChallenge(d, req.ChallengeToken, req.Signature, req.ServerKeyVersion, "recovery sign")
	if !ok {
		return resp
	}
	return signRecoveryChallenge(d, challenge, req.RecoveryHandle)
}

func signRecoveryChallenge(d Deps, challenge accountChallenge, recoveryHandle string) proto.BaseResponse {

	var challengeSignatureBase64 string
	useErr := useRecoverySigningKey(d, recoveryHandle, func(privKey *crypto.SigningPrivateKey) error {
		signature, err := challenge.signWith(privKey)
		if err != nil {
			return errors.New("failed to sign challenge token: " + err.Error())
		}
		challengeSignatureBase64 = signature
		return nil
	})
	if useErr != nil {
		return sessionUseError(useErr, "recovery sign")
	}

	d.Logger.Println("recovery sign successful (handle-based)")
	return proto.BaseResponse{Success: true, Data: proto.RecoverySignResponseData{Signature: challengeSignatureBase64}}
}

// useRecoverySigningKey runs use with the old signing key behind handle, while
// the store holds its mutex. The key is wiped afterwards.
func useRecoverySigningKey(d Deps, handle string, use func(*crypto.SigningPrivateKey) error) error {
	return d.RecoverySessions.Use(handle, func(bundle []byte) error {
		return useRecoveryBundle(bundle, func(signingPrivate, _ *memguard.LockedBuffer, _ string) error {
			key, err := crypto.AccountSigningKey.ParsePrivate(string(signingPrivate.Bytes()))
			if err != nil {
				return errors.New("failed to parse old signing key")
			}
			defer key.Wipe()
			return use(key)
		})
	})
}

// useRecoveryEncryptionKey is the same for the old encryption key.
func useRecoveryEncryptionKey(d Deps, handle string, use func(*crypto.EncryptionPrivateKey) error) error {
	return d.RecoverySessions.Use(handle, func(bundle []byte) error {
		return useRecoveryBundle(bundle, func(_, encryptionPrivate *memguard.LockedBuffer, _ string) error {
			key, err := crypto.AccountEncryptionKey.ParsePrivate(string(encryptionPrivate.Bytes()))
			if err != nil {
				return errors.New("failed to parse old encryption key")
			}
			defer key.Wipe()
			return use(key)
		})
	})
}

// recoveredDEKCommitment reads from the bundle behind handle which personal
// DEK is the account's. The typed RK24 opened it, so no password wrap that
// somebody stored meanwhile can say otherwise.
func recoveredDEKCommitment(d Deps, handle string) (commitment string, err error) {
	err = d.RecoverySessions.Use(handle, func(bundle []byte) error {
		return useRecoveryBundle(bundle, func(_, _ *memguard.LockedBuffer, value string) error {
			commitment = value
			return nil
		})
	})
	return commitment, err
}

// recoveryStatementInput is what the keypair step needs to produce the
// rotation statement. The handle points at the OLD private keys; the composite
// action passes the one it opened itself.
type recoveryStatementInput struct {
	accountID      string
	rotatedAt      int64
	recoveryHandle string
}

func generateKeypairWithRecoveryWrapKey(
	d Deps, wrapKey *memguard.LockedBuffer, statementInput recoveryStatementInput,
) proto.BaseResponse {

	keys, err := generateAccountKeys(statementInput.accountID)
	if err != nil {
		d.Logger.Printf("recovery wrap error: account key generation failed: %v", err)
		return errs.CodeResponse(errs.ErrCodeInternal, "keypair generation failed: "+err.Error())
	}
	defer keys.destroy()

	commitment, err := recoveredDEKCommitment(d, statementInput.recoveryHandle)
	if err != nil {
		return sessionUseError(err, "recovery wrap")
	}
	wrappedB64, err := wrapRecoveryBundle(d, wrapKey.Bytes(), keys.signingPrivate, keys.encryptionPrivate, commitment)
	if err != nil {
		d.Logger.Printf("recovery wrap error: %v", err)
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "wrapping the account keys failed: "+err.Error())
	}

	// The rotation statement is built before the Keychain is touched, so a
	// signing failure leaves the active keypair where it was rather than
	// installing a new key that no statement explains.
	statement, err := buildRecoveryRotationStatement(d, statementInput, keys.signingPrivate, keys.signingPublicPEM)
	if err != nil {
		d.Logger.Printf("recovery wrap error: rotation statement failed: %v", err)
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "rotation statement failed: "+err.Error())
	}

	// Staged, not active: the active keypair and session code stay as they
	// are until save_session_code sees the server accept this key. A recovery
	// the server refuses or never receives changes nothing a login needs.
	if err := keychain.StagePendingRecoveryKeypair(d.Store, keys.stored()); err != nil {
		pendingEventID, idErr := keychain.PendingKeyTransparencyEventID([]byte(keys.signingPublicPEM))
		if idErr == nil {
			_ = keychain.DeletePendingKeyTransparencyEvent(d.Store, pendingEventID)
		}
		d.Logger.Printf("recovery wrap error: staging the new keypair failed: %v", err)
		return activeKeyFailure(err, errs.CodeResponse(errs.ErrCodeStorageFailure, "staging the recovery keypair failed: "+err.Error()))
	}

	// After the keys it names: a prepare refused above leaves the value staged
	// before as it was. Without the value the recovery does not go on.
	if err := keychain.StagePendingRecoveryDEKCommitment(d.Store, statementInput.accountID, keys.signingPublicPEM, commitment); err != nil {
		_, _ = keychain.DiscardPendingRecoveryKeypair(d.Store, keys.signingPublicPEM)
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "staging the recovered account state failed")
	}

	d.Logger.Println("recovery keypair generated, wrapped, staged, and declared")
	return proto.BaseResponse{Success: true, Data: proto.GenerateKeypairWithRecoveryWrapResponseData{
		PublicKey:              keys.signingPublicPEM,
		EncryptionPublicKey:    keys.encryptionPublicPEM,
		EncryptionKeySignature: keys.encryptionKeySignature,
		WrappedKeeper:          wrappedB64,
		RotationStatement:      statement,
	}}
}

// buildRecoveryRotationStatement signs the statement for a recovery.
//
// The OLD half is signed through the recovery handle, inside the one Use call
// that also derives the old public key from the same private key. Deriving it
// there rather than reading the Keychain is what keeps the two halves
// consistent: the statement then describes the key the recovery actually
// restored, not whatever the active slot happens to hold.
func buildRecoveryRotationStatement(
	d Deps, in recoveryStatementInput, newPrivKeyBuf *memguard.LockedBuffer, newPublicPEM string,
) (proto.KeyRotationStatement, error) {
	var statement proto.KeyRotationStatement
	useErr := useRecoverySigningKey(d, in.recoveryHandle, func(oldPrivKey *crypto.SigningPrivateKey) error {
		oldPublicPEM, err := crypto.PublicKeyToPEM(oldPrivKey.Public())
		if err != nil {
			return errors.New("failed to render old public key: " + err.Error())
		}
		built, err := buildRotationStatement(rotationStatementInput{
			accountID: in.accountID,
			// Fixed, never taken from the caller. A recovery declares itself
			// a recovery.
			reason:       proto.KeyRotationReasonRecovery,
			rotatedAt:    in.rotatedAt,
			oldPublicPEM: oldPublicPEM,
			newPublicPEM: newPublicPEM,
			signOld: func(canonical string) (string, error) {
				signature, err := crypto.SignData(oldPrivKey, canonical)
				if err != nil {
					return "", err
				}
				return base64.StdEncoding.EncodeToString(signature), nil
			},
			signNew: func(canonical string) (string, error) {
				return signDataSecure(newPrivKeyBuf, canonical)
			},
		})
		if err != nil {
			return err
		}
		statement = built
		return nil
	})
	if useErr != nil {
		return proto.KeyRotationStatement{}, useErr
	}
	canonical, err := keytransparency.EncodeAccountKeyRotationStatement(statement)
	if err != nil {
		return proto.KeyRotationStatement{}, err
	}
	pendingEventID, err := keychain.PendingKeyTransparencyEventID([]byte(newPublicPEM))
	if err == nil {
		err = keychain.StageKeyTransparencyEvent(d.Store, statement.AccountID, pendingEventID, canonical)
	}
	if err != nil {
		return proto.KeyRotationStatement{}, errors.New("recovery rotation statement could not be recorded locally")
	}
	return statement, nil
}
