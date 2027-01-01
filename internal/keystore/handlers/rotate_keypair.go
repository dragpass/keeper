// rotate_keypair.go — voluntary rotation of the account's signing and
// encryption keys, together (Prepare + Promote).
//
// Stuck-state diagnostic/cleanup (Status / Abort) lives in
// rotate_keypair_status.go.

package handlers

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/keytransparency"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

const rotateKeyConfirmationPayloadType = "rotate_key_confirmation:v1"

type rotateKeyConfirmationPayload struct {
	Type                   string `json:"type"`
	ConfirmationToken      string `json:"confirmation_token"`
	AccountID              string `json:"account_id"`
	PendingPublicKeySHA256 string `json:"pending_public_key_sha256"`
	ExpiresAt              int64  `json:"expires_at"`
}

// HandleRotateUserKeypairPrepare — generates both new key pairs and signs with
// the old and the new signing key.
func HandleRotateUserKeypairPrepare(d Deps, req proto.RotateUserKeypairPrepareRequest) proto.BaseResponse {
	d.Logger.Println("rotate user keypair prepare request processing...")

	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}

	// Wraps the 4-step server signature verification into a single helper call.
	if ok, resp := verifyServerSig(d, req.ChallengeToken, req.ServerSignature, req.ServerKeyVersion, "rotate keypair prepare"); !ok {
		return resp
	}

	if rotatedAtTooFarAhead(d, req.RotatedAt) {
		return errs.CodeResponse(errs.ErrCodeValidation, "rotated_at is too far in the future")
	}

	// Read before the pending slot is touched: without an active key the
	// pending keys are a signup's, and this action does not replace those.
	oldPrivBuf, err := getSigningPrivateKeySecure(d.Store)
	if err != nil {
		return activeKeyFailure(err, errs.CodeResponse(errs.ErrCodeNotFound, "active keypair not found (signup required first): "+err.Error()))
	}
	defer oldPrivBuf.Destroy()

	// Overwrites any existing pending — UX is "restart" with fresh keys.
	// (A previous prepare may have ended without promote; if the caller wanted
	// to retry, an explicit cancel would be expected, but the first iteration
	// just overwrites.) Not while their promotion is unfinished: those keys
	// are the account's.
	if _, err := keychain.RemovePendingAccountKeys(d.Store); err != nil {
		return activeKeyFailure(err, errs.CodeResponse(errs.ErrCodeStorageFailure, "clear pending keys: "+err.Error()))
	}
	dropPending := func() { _, _ = keychain.RemovePendingAccountKeys(d.Store) }

	keys, err := generateAccountKeys(req.AccountID)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeInternal, "keypair generation failed: "+err.Error())
	}
	defer keys.destroy()

	if err := keychain.StagePendingAccountKeys(d.Store, keys.stored()); err != nil {
		dropPending()
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "save pending keys: "+err.Error())
	}

	// sign the challenge with ACTIVE (OLD) signing key (proves OLD ownership)
	oldSigB64, err := signDataSecure(oldPrivBuf, req.ChallengeToken)
	if err != nil {
		dropPending()
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "old signature failed: "+err.Error())
	}

	// sign the challenge with NEW (pending) signing key (proves NEW ownership)
	newSigB64, err := signDataSecure(keys.signingPrivate, req.ChallengeToken)
	if err != nil {
		dropPending()
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "new signature failed: "+err.Error())
	}

	// The peer-verifiable statement. Its OLD fingerprint comes from the
	// Keychain's active public key and its NEW one from the keypair generated
	// above, both hashed as PEM bytes — the same formula the Extension and the
	// server apply to the same bytes.
	oldPubPEM, err := keychain.GetPublicKey(d.Store)
	if err != nil {
		dropPending()
		return errs.CodeResponse(errs.ErrCodeNotFound, "active public key not found: "+err.Error())
	}
	statement, err := buildRotationStatement(rotationStatementInput{
		accountID:    req.AccountID,
		reason:       req.Reason,
		rotatedAt:    req.RotatedAt,
		oldPublicPEM: oldPubPEM,
		newPublicPEM: keys.signingPublicPEM,
		signOld:      func(canonical string) (string, error) { return signDataSecure(oldPrivBuf, canonical) },
		signNew:      func(canonical string) (string, error) { return signDataSecure(keys.signingPrivate, canonical) },
	})
	if err != nil {
		dropPending()
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "rotation statement failed: "+err.Error())
	}
	canonical, err := keytransparency.EncodeAccountKeyRotationStatement(statement)
	pendingEventID, idErr := keychain.PendingKeyTransparencyEventID([]byte(keys.signingPublicPEM))
	if err == nil {
		err = idErr
	}
	if err == nil {
		err = keychain.StageKeyTransparencyEvent(d.Store, statement.AccountID, pendingEventID, canonical)
	}
	if err != nil {
		dropPending()
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "rotation statement could not be recorded locally")
	}

	d.Logger.Println("rotate user keypair prepare successful (pending stored, challenge and statement signatures generated)")
	return proto.BaseResponse{Success: true, Data: proto.RotateUserKeypairPrepareResponseData{
		NewPublicKey:              keys.signingPublicPEM,
		NewEncryptionPublicKey:    keys.encryptionPublicPEM,
		NewEncryptionKeySignature: keys.encryptionKeySignature,
		NewEncryptionKeyAlg:       proto.AccountEncryptionKeyAlg,
		OldSignature:              oldSigB64,
		NewSignature:              newSigB64,
		RotationStatement:         statement,
	}}
}

// HandleRotateUserKeypairPromote — promotes pending → active after verifying the server confirmation.
func HandleRotateUserKeypairPromote(d Deps, req proto.RotateUserKeypairPromoteRequest) proto.BaseResponse {
	d.Logger.Println("rotate user keypair promote request processing...")

	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}

	// Verify the signed confirmation payload with the server public key. The
	// payload contains the pending public-key hash and an expiry, so the
	// server Redis TTL / account binding semantics carry through to the
	// Keeper promote boundary.
	if ok, resp := verifyServerSig(d, req.ConfirmationPayload, req.ConfirmationSignature, req.ServerKeyVersion, "rotate keypair promote"); !ok {
		return resp
	}

	payload, err := parseRotateKeyConfirmationPayload(req.ConfirmationPayload)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeValidation, err.Error())
	}
	if payload.ConfirmationToken != req.ConfirmationToken {
		return errs.CodeResponse(errs.ErrCodeValidation, "confirmation token does not match signed payload")
	}
	if d.Now().Unix() > payload.ExpiresAt {
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "rotate-key confirmation expired")
	}

	// promote requires pending to exist
	if _, err := keychain.GetPendingPrivateKey(d.Store); err != nil {
		return errs.CodeResponse(errs.ErrCodeNotFound, "no pending keypair to promote (call prepare first)")
	}
	pendingPub, err := keychain.GetPendingPublicKey(d.Store)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeNotFound, "pending public key not found")
	}
	if payload.PendingPublicKeySHA256 != pendingPublicKeyHash(pendingPub) {
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "pending public key does not match signed confirmation")
	}
	pendingEventID, err := keychain.PendingKeyTransparencyEventID([]byte(pendingPub))
	if err == nil {
		err = keychain.PromoteKeyTransparencyEvent(d.Store, pendingEventID)
	}
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "confirmed rotation statement could not be recorded locally")
	}

	promoted, err := keychain.PromotePendingKeypair(d.Store)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "promote pending keypair failed: "+err.Error())
	}
	if !promoted {
		return errs.CodeResponse(errs.ErrCodeNotFound, "no pending keypair to promote")
	}

	// New active public key in response — for caller (Extension) UI update / verification.
	activePub, err := keychain.GetPublicKey(d.Store)
	if err != nil {
		return errs.Response(err) // ErrSecretNotFound → not_found
	}

	d.Logger.Println("rotate user keypair promote successful (pending → active)")
	return proto.BaseResponse{Success: true, Data: proto.RotateUserKeypairPromoteResponseData{
		Promoted:        true,
		ActivePublicKey: activePub,
	}}
}

func parseRotateKeyConfirmationPayload(raw string) (rotateKeyConfirmationPayload, error) {
	var payload rotateKeyConfirmationPayload
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return payload, err
	}
	if payload.Type != rotateKeyConfirmationPayloadType {
		return payload, errors.New("invalid rotate-key confirmation payload type")
	}
	if payload.ConfirmationToken == "" {
		return payload, errors.New("confirmation payload missing confirmation_token")
	}
	if payload.AccountID == "" {
		return payload, errors.New("confirmation payload missing account_id")
	}
	if payload.PendingPublicKeySHA256 == "" {
		return payload, errors.New("confirmation payload missing pending_public_key_sha256")
	}
	if payload.ExpiresAt <= 0 {
		return payload, errors.New("confirmation payload missing expires_at")
	}
	return payload, nil
}

func pendingPublicKeyHash(pendingPubPEM string) string {
	pendingPubB64 := base64.StdEncoding.EncodeToString([]byte(pendingPubPEM))
	sum := sha256.Sum256([]byte(pendingPubB64))
	return hex.EncodeToString(sum[:])
}
