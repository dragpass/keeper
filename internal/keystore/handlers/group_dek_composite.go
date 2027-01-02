// group_dek_composite.go — raw-free composite actions on the Keeper side
// that keep the Group DEK out of the Extension JS heap during admin flows.
//
//   - HandleGroupDEKGenerateAndOpen: generate new raw 32B inside the Keeper →
//     register with GroupSessionStore → RSA-OAEP wrap with my encryption key. The
//     response carries only the handle + wrappedForMe. raw is not included.
//   - HandleDEKRewrapForMember: unwrap my wrapped DEK with the Keychain
//     encryption private key → RSA-OAEP wrap with the other party's encryption
//     key. The response
//     carries only wrappedForOther.

package handlers

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/secure"
)

// HandleGroupDEKGenerateAndOpen generates a raw 32B Group DEK inside the
// Keeper, registers it with the GroupSessionStore, and simultaneously
// RSA-OAEP-wraps it with this Keeper's own encryption key for return. A
// my_public_key that is not this Keeper's signing key is refused. The raw bytes are
// not included in the response and do not reside in the Extension JS heap.
func HandleGroupDEKGenerateAndOpen(d Deps, req proto.GroupDEKGenerateAndOpenRequest) proto.BaseResponse {
	d.Logger.Println("group dek generate and open request processing...")

	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}

	me, err := resolveAccountRecipient(d, "", namedRecipient{publicKey: req.MyPublicKey})
	if err != nil {
		return recipientFailure(d, err, "my public key", "my_public_key")
	}
	myKey, err := me.encryptionKey()
	if err != nil {
		return encryptionKeyNotVouched(d)
	}

	rawDEK := make([]byte, 32)
	if err := d.FillRandom(rawDEK); err != nil {
		d.Logger.Printf("group dek generate error: rand failed: %v", err)
		return errs.CodeResponse(errs.ErrCodeInternal, "rand failed: "+err.Error())
	}

	encrypted, err := wrapGrant(myKey, rawDEK, req.GrantContext)
	if err != nil {
		secure.Zeroize(rawDEK)
		d.Logger.Printf("group dek generate error: RSA-OAEP encrypt failed: %v", err)
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "RSA-OAEP encrypt failed: "+err.Error())
	}
	if req.GrantContext.IsAuditOnly() {
		if resp, ok := selfOpenAuditGrant(d, encrypted, rawDEK, myKey.WrapAlgorithm(), req.GrantContext); !ok {
			secure.Zeroize(rawDEK)
			return resp
		}
	}

	label := handleLabel("", req.GrantContext)
	if req.GrantContext != nil {
		if binding, found, bindErr := keychain.GetAccountBinding(d.Store); bindErr == nil && found && !binding.SignedOut && binding.Generation != 0 {
			label.GeneratedSourceDigest = sha256.Sum256(encrypted)
			label.GeneratedAccountID = binding.AccountID
			label.GeneratedBindingGeneration = binding.Generation
		}
	}
	handle, expiresAt, openErr := d.GroupSessions.OpenLabeled(rawDEK, label)
	if openErr != nil {
		secure.Zeroize(rawDEK)
		d.Logger.Printf("group dek generate error: store.Open failed: %v", openErr)
		return errs.CodeResponse(errs.ErrCodeInternal, "store open failed: "+openErr.Error())
	}

	encryptedB64 := base64.StdEncoding.EncodeToString(encrypted)
	d.Logger.Println("group dek generate and open successful (raw never left Keeper)")
	return proto.BaseResponse{Success: true, Data: proto.GroupDEKGenerateAndOpenResponseData{
		GroupHandle:       handle,
		ExpiresAtMs:       expiresAt.UnixMilli(),
		EncryptedForMeB64: encryptedB64,
		WrappingAlg:       string(myKey.WrapAlgorithm()),
	}}
}

// HandleDEKRewrapForMember unwraps my wrapped Group DEK with the Keychain
// encryption private key and rewraps it with the other party's encryption key.
//
// When the request names the peer's account, the peer key pin is checked first
// and a key that changed without a valid rotation chain closes the action with
// peer_key_changed before anything is unwrapped. The server chose the public
// key in this request; the pin is the only thing on this device that remembers
// which key it chose last time. A request that names no account may only
// target this Keeper's own active or staged key (group_dek_rewrap_target.go).
func HandleDEKRewrapForMember(d Deps, req proto.DEKRewrapForMemberRequest) proto.BaseResponse {
	d.Logger.Println("dek rewrap for member request processing...")

	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}

	other, err := resolveAccountRecipient(d, req.OwnerAccountID, memberRecipient(req))
	if err != nil {
		return recipientFailure(d, err, "other public key", "other_public_key")
	}

	encrypted, err := base64.StdEncoding.DecodeString(req.WrappedForMeB64)
	if err != nil {
		d.Logger.Printf("dek rewrap for member error: failed to decode wrapped_for_me_b64: %v", err)
		return errs.CodeResponse(errs.ErrCodeValidation, "failed to decode wrapped_for_me_b64: "+err.Error())
	}

	// The fingerprint is taken over the PEM exactly as it arrived, not over a
	// re-serialization of the parsed key: the Extension and the server hash
	// the same bytes, and re-encoding here would quietly break the match.
	pinStates, pinResp, ok := enforcePeerKeyPins(d, req.OwnerAccountID, []peerKeyPinCheck{{
		accountID:             req.OtherAccountID,
		recipient:             other,
		observed:              crypto.AccountKeyFingerprint([]byte(req.OtherPublicKey)),
		publicKey:             req.OtherPublicKey,
		statements:            req.RotationStatements,
		enrollmentEvidence:    req.EnrollmentEvidence,
		encryptionKeyEvidence: req.EncryptionKeyEvidence,
	}})
	if !ok {
		return pinResp
	}
	pinEnforced := req.OtherAccountID != ""
	pinState := ""
	if pinEnforced {
		pinState = pinStates[0]
	}
	otherKey, err := other.encryptionKey()
	if err != nil {
		return encryptionKeyNotVouched(d)
	}

	privKeyBuf, err := getEncryptionPrivateKeySecure(d.Store)
	if err != nil {
		d.Logger.Printf("dek rewrap for member error: failed to get private key: %v", err)
		return errs.Response(err) // ErrSecretNotFound → not_found
	}
	defer privKeyBuf.Destroy()

	groupDEK, err := openWithEncryptionKey(privKeyBuf, encrypted, req.WrappingAlg, req.GrantContext)
	if err != nil {
		d.Logger.Printf("dek rewrap for member error: RSA-OAEP decrypt failed (labeled=%t)", req.GrantContext.IsLabeled())
		return grantOpenFailure(req.GrantContext, err)
	}
	defer secure.Zeroize(groupDEK)

	if len(groupDEK) != 32 {
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, errors.New("unexpected group dek length (want 32)").Error())
	}

	newEncrypted, err := wrapGrant(otherKey, groupDEK, req.GrantContext)
	if err != nil {
		d.Logger.Printf("dek rewrap for member error: RSA-OAEP encrypt failed: %v", err)
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "RSA-OAEP encrypt failed: "+err.Error())
	}

	newEncryptedB64 := base64.StdEncoding.EncodeToString(newEncrypted)
	d.Logger.Printf("dek rewrap for member successful (raw group dek never left Keeper, pin_enforced=%t)", pinEnforced)
	return proto.BaseResponse{Success: true, Data: proto.DEKRewrapForMemberResponseData{
		EncryptedForOtherB64: newEncryptedB64,
		WrappingAlg:          string(otherKey.WrapAlgorithm()),
		PinEnforced:          pinEnforced,
		PinState:             pinState,
	}}
}

// memberRecipient is the one recipient of a rewrap for a member.
func memberRecipient(req proto.DEKRewrapForMemberRequest) namedRecipient {
	return namedRecipient{
		accountID: req.OtherAccountID, publicKey: req.OtherPublicKey,
		encryptionPublicKey: req.OtherEncryptionPublicKey, encryptionKeySignature: req.OtherEncryptionKeySignature,
	}
}

// listedRecipient is one account of a recipient list.
func listedRecipient(recipient proto.DEKRewrapRecipient) namedRecipient {
	return namedRecipient{
		accountID: recipient.AccountID, publicKey: recipient.PublicKey,
		encryptionPublicKey: recipient.EncryptionPublicKey, encryptionKeySignature: recipient.EncryptionKeySignature,
	}
}

// HandleDEKUnwrapAndRewrapForMany unwraps my wrapped Group DEK once with the
// Keychain encryption private key, then RSA-OAEP re-wraps it to every
// recipient's encryption key, or to the org archive key where a recipient is
// marked as that. The raw Group DEK is unwrapped a single time, lives
// only inside a zeroized buffer, and the response carries only the parallel
// list of new wraps (same raw-free guarantee as HandleDEKRewrapForMember,
// amortized over N recipients).
func HandleDEKUnwrapAndRewrapForMany(d Deps, req proto.DEKUnwrapAndRewrapForManyRequest) proto.BaseResponse {
	d.Logger.Println("dek unwrap and rewrap for many request processing...")

	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}

	recipients := req.Recipients

	// Parse every recipient public key up front so a bad key fails before we
	// unwrap the raw Group DEK.
	archiveKeys := make([]*crypto.PublicKey, len(recipients))
	accounts := make([]accountRecipient, len(recipients))
	checks := make([]peerKeyPinCheck, len(recipients))
	pinEnforced := false
	for i, recipient := range recipients {
		if recipient.OrgArchive {
			key, err := crypto.ArchiveKey.ParsePublic(recipient.PublicKey)
			if err != nil {
				d.Logger.Printf("dek unwrap and rewrap for many error: failed to parse archive public key [%d]: %v", i, err)
				return errs.CodeResponse(errs.ErrCodeValidation, "failed to parse recipient public key: "+err.Error())
			}
			archiveKeys[i] = key
			continue
		}
		account, err := resolveAccountRecipient(d, req.OwnerAccountID, listedRecipient(recipient))
		if err != nil {
			return recipientFailure(d, err, "recipient public key", "recipients.public_key")
		}
		accounts[i] = account
		checks[i] = peerKeyPinCheck{
			accountID:             recipient.AccountID,
			recipient:             account,
			observed:              crypto.AccountKeyFingerprint([]byte(recipient.PublicKey)),
			publicKey:             recipient.PublicKey,
			statements:            recipient.RotationStatements,
			enrollmentEvidence:    recipient.EnrollmentEvidence,
			encryptionKeyEvidence: recipient.EncryptionKeyEvidence,
		}
		if recipient.AccountID != "" {
			pinEnforced = true
		}
	}

	// Every recipient is judged before the first wrap. This is the call that
	// rotation uses, and a rotation that wrapped the first ten members and
	// then refused the eleventh would leave the org holding two DEKs.
	pinStates, pinResp, ok := enforcePeerKeyPins(d, req.OwnerAccountID, checks)
	if !ok {
		return pinResp
	}
	if !pinEnforced {
		pinStates = nil
	}
	targets := make([]crypto.Wrapper, len(recipients))
	for i := range recipients {
		if archiveKeys[i] != nil {
			targets[i] = archiveKeys[i]
			continue
		}
		key, err := accounts[i].encryptionKey()
		if err != nil {
			return encryptionKeyNotVouched(d)
		}
		targets[i] = key
	}

	encrypted, err := base64.StdEncoding.DecodeString(req.WrappedForMeB64)
	if err != nil {
		d.Logger.Printf("dek unwrap and rewrap for many error: failed to decode wrapped_for_me_b64: %v", err)
		return errs.CodeResponse(errs.ErrCodeValidation, "failed to decode wrapped_for_me_b64: "+err.Error())
	}

	privKeyBuf, err := getEncryptionPrivateKeySecure(d.Store)
	if err != nil {
		d.Logger.Printf("dek unwrap and rewrap for many error: failed to get private key: %v", err)
		return errs.Response(err) // ErrSecretNotFound → not_found
	}
	defer privKeyBuf.Destroy()

	groupDEK, err := openWithEncryptionKey(privKeyBuf, encrypted, req.WrappingAlg, req.GrantContext)
	if err != nil {
		d.Logger.Printf("dek unwrap and rewrap for many error: RSA-OAEP decrypt failed (labeled=%t)", req.GrantContext.IsLabeled())
		return grantOpenFailure(req.GrantContext, err)
	}
	defer secure.Zeroize(groupDEK)

	if len(groupDEK) != 32 {
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, errors.New("unexpected group dek length (want 32)").Error())
	}

	// Narrowing wraps under the decrypt-only label; otherwise every wrap keeps
	// the label the grant opened with.
	outContext := req.OutputGrantContext()
	wraps := make([]string, len(targets))
	wrappingAlgs := make([]string, len(targets))
	for i, pub := range targets {
		newEncrypted, err := wrapGrant(pub, groupDEK, outContext)
		if err != nil {
			d.Logger.Printf("dek unwrap and rewrap for many error: RSA-OAEP encrypt failed [%d]: %v", i, err)
			return errs.CodeResponse(errs.ErrCodeCryptoFailure, "RSA-OAEP encrypt failed: "+err.Error())
		}
		wraps[i] = base64.StdEncoding.EncodeToString(newEncrypted)
		wrappingAlgs[i] = string(pub.WrapAlgorithm())
	}

	d.Logger.Printf(
		"dek unwrap and rewrap for many successful (%d recipients, raw group dek never left Keeper, pin_enforced=%t)",
		len(wraps), pinEnforced,
	)
	return proto.BaseResponse{Success: true, Data: proto.DEKUnwrapAndRewrapForManyResponseData{
		EncryptedForRecipientsB64: wraps,
		WrappingAlgs:              wrappingAlgs,
		PinEnforced:               pinEnforced,
		PinStates:                 pinStates,
	}}
}

// selfOpenAuditGrant opens the audit-only wrap this Keeper just made for itself
// and checks it yields the same DEK. A rotation built on a grant the label
// does not open would leave the org on a key nobody can use; this is where it
// is caught, before the wrap leaves the Keeper.
func selfOpenAuditGrant(d Deps, encrypted, rawDEK []byte, wrappingAlg crypto.Algorithm, gc *proto.GrantContext) (proto.BaseResponse, bool) {
	privKeyBuf, err := getEncryptionPrivateKeySecure(d.Store)
	if err != nil {
		return errs.Response(err), false
	}
	defer privKeyBuf.Destroy()
	opened, err := openWithEncryptionKey(privKeyBuf, encrypted, string(wrappingAlg), gc)
	if err != nil {
		d.Logger.Println("group dek generate refused: the audit-only wrap does not open with this Keeper's key")
		return errs.CodeResponse(errs.ErrCodeValidation,
			"my_public_key: an audit-only grant must be wrapped to this Keeper's own key"), false
	}
	defer secure.Zeroize(opened)
	if subtle.ConstantTimeCompare(opened, rawDEK) != 1 {
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "audit-only grant self-check failed"), false
	}
	return proto.BaseResponse{}, true
}
