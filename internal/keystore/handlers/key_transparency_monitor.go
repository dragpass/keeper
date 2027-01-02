package handlers

import (
	"encoding/base64"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/keytransparency"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

func HandleKeyTransparencyMonitor(d Deps, request proto.KeyTransparencyMonitorRequest) proto.BaseResponse {
	if err := request.Validate(); err != nil {
		return errs.CodeResponse(errs.ErrCodeValidation, "key transparency monitor request is invalid")
	}
	trust, err := usableTrust(d)
	if err != nil {
		return keyTransparencyRefusal(d, err)
	}
	if trust == nil {
		return keyTransparencyRefusal(d, keytransparency.ErrInvalidCheckpoint)
	}
	response := proto.KeyTransparencyMonitorResponse{
		AccountID: request.AccountID,
		Events:    make([]proto.KeyTransparencyMonitorEventResult, 0, len(request.Events)),
	}
	for _, event := range request.Events {
		statement, err := base64.StdEncoding.DecodeString(event.Evidence.StatementB64)
		if err != nil {
			return keyTransparencyRefusal(d, keytransparency.ErrInvalidCheckpoint)
		}
		verified, err := keytransparency.VerifyAccountStatement(statement, request.AccountID)
		if err != nil || verified.SourceType != event.SourceType {
			return keyTransparencyRefusal(d, keytransparency.ErrInvalidCheckpoint)
		}
		checkpoint, err := keytransparency.VerifyAndPersistEvidence(d.Store, *trust, event.Evidence, statement)
		if err != nil {
			return keyTransparencyRefusal(d, err)
		}
		known, err := isOwnKeyTransparencyEvent(d, request.AccountID, statement, verified)
		if err != nil {
			return errs.CodeResponse(errs.ErrCodeStorageFailure, "key transparency event state is unavailable")
		}
		response.Events = append(response.Events, proto.KeyTransparencyMonitorEventResult{
			EventID: event.EventID, SourceType: verified.SourceType, DeviceID: verified.DeviceID,
			Fingerprint: verified.Fingerprint, Reason: verified.Reason, KnownOnThisDevice: known,
		})
		response.Checked++
		response.CheckpointSize = checkpoint.Checkpoint.Size
	}
	return proto.BaseResponse{Success: true, Data: response}
}

// isOwnKeyTransparencyEvent reports whether this device made the key the event
// is about.
func isOwnKeyTransparencyEvent(d Deps, accountID string, statement []byte, verified keytransparency.VerifiedStatement) (bool, error) {
	// An encryption key is this device's only when it made this very pair.
	// The statement alone, or the signing key being the active one, would
	// pass a second encryption key that someone else got signed.
	if verified.SourceType == keytransparency.StatementAccountEncryptionKey {
		made, found, err := keychain.GeneratedEncryptionKey(d.Store, accountID, verified.AccountKeyFingerprint)
		return found && made == verified.Fingerprint, err
	}
	known, err := keychain.HasKnownKeyTransparencyEvent(d.Store, accountID, statement)
	if err != nil || known {
		return known, err
	}
	switch verified.SourceType {
	case keytransparency.StatementAccountKeyEnrollment:
		if isOwnActiveKey(d, verified.Fingerprint) {
			return true, nil
		}
		// The key this device signed up with, once it has been replaced.
		_, found, err := keychain.GeneratedEncryptionKey(d.Store, accountID, verified.Fingerprint)
		return found, err
	case keytransparency.StatementDeviceRequestKeyBinding:
		deviceID, found, deviceErr := keychain.GetDeviceID(d.Store)
		pub, pubErr := keychain.GetRequestSigningPublicKey(d.Store)
		return deviceErr == nil && pubErr == nil && found && deviceID == verified.DeviceID &&
			pub != "" && pub == verified.DevicePublicKey && isOwnActiveKey(d, verified.AccountKeyFingerprint), nil
	}
	return false, nil
}

// isOwnActiveKey reports whether fingerprint is the account key this Keeper
// holds. An enrollment of that key is this device's own signup: the statement
// was verified to carry that key's signature, which only a holder of the
// private key can make, and signup stages no statement for the digest record.
func isOwnActiveKey(d Deps, fingerprint string) bool {
	own, err := keychain.GetPublicKey(d.Store)
	if err != nil || own == "" {
		return false
	}
	return crypto.AccountKeyFingerprint([]byte(own)) == fingerprint
}
