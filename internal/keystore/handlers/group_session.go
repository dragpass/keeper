// group_session.go — Group DEK opaque handle handlers.
// HandleGroupSessionOpen / Close / Status — three actions routed by the dispatcher.
package handlers

import (
	"crypto/sha256"
	"encoding/base64"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/secure"
)

// HandleGroupSessionOpen unwraps a wrapped Group DEK with the Keychain's
// active private key, registers it with GroupSessionStore, and returns the
// handle ID.
func HandleGroupSessionOpen(d Deps, req proto.GroupSessionOpenRequest) proto.BaseResponse {
	d.Logger.Println("group session open request processing...")

	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}

	encrypted, err := base64.StdEncoding.DecodeString(req.EncryptedGroupDEK)
	if err != nil {
		d.Logger.Printf("group session open error: failed to decode encrypted_group_dek: %v", err)
		return errs.CodeResponse(errs.ErrCodeValidation, "failed to decode encrypted_group_dek: "+err.Error())
	}

	privKeyBuf, err := getPrivateKeySecure(d.Store)
	if err != nil {
		d.Logger.Printf("group session open error: failed to get private key: %v", err)
		return errs.Response(err) // ErrSecretNotFound → not_found
	}
	defer privKeyBuf.Destroy()

	privKey, err := crypto.ParsePrivateKey(string(privKeyBuf.Bytes()))
	if err != nil {
		d.Logger.Printf("group session open error: failed to parse private key: %v", err)
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "failed to parse private key: "+err.Error())
	}

	rawDEK, err := unwrapGrant(privKey, encrypted, req.GrantContext)
	if err != nil {
		d.Logger.Printf("group session open error: RSA-OAEP decrypt failed (labeled=%t)", req.GrantContext.IsLabeled())
		return grantOpenFailure(req.GrantContext, err)
	}
	if len(rawDEK) != 32 {
		secure.Zeroize(rawDEK)
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "unexpected group dek length (want 32)")
	}

	label := handleLabel(req.OrgID, req.GrantContext)
	label.GrantDigest = sha256.Sum256(encrypted)
	handle, expiresAt, err := d.GroupSessions.OpenLabeled(rawDEK, label)
	if err != nil {
		secure.Zeroize(rawDEK)
		d.Logger.Printf("group session open error: store.Open failed: %v", err)
		return errs.CodeResponse(errs.ErrCodeInternal, "store open failed: "+err.Error())
	}

	d.Logger.Println("group session open successful")
	return proto.BaseResponse{Success: true, Data: proto.GroupSessionOpenResponseData{
		GroupHandle: handle,
		ExpiresAtMs: expiresAt.UnixMilli(),
	}}
}

// HandleGroupSessionClose explicitly discards the handle. Idempotent — a
// missing handle also returns success.
func HandleGroupSessionClose(d Deps, req proto.GroupSessionCloseRequest) proto.BaseResponse {
	d.Logger.Println("group session close request processing...")

	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}

	d.GroupSessions.Close(req.GroupHandle)
	purgeHandleChallenges(d, req.GroupHandle)
	d.Logger.Println("group session close successful")
	return proto.BaseResponse{Success: true, Data: proto.GroupSessionCloseResponseData{}}
}

// purgeHandleChallenges drops every pending challenge that was authorized
// against a handle that is now closed: a secure-message reveal, a Group
// display (an audit display included), a change baseline or comparison.
// The key they were given for is gone, so the permission goes with it
// instead of waiting out its deadline. Every store that binds a challenge
// to a group handle is listed here (lv207). The rewrap store is not one of
// them: no rewrap context is built with a handle, and a rewrap from a
// handle checks at execution that the handle is still open.
func purgeHandleChallenges(d Deps, handle string) {
	d.MessageChallenges.PurgeHandle(handle)
	d.GroupDisplayChallenges.PurgeHandle(handle)
	d.ChangeBaselineChallenges.PurgeHandle(handle)
	d.ChangeCompareChallenges.PurgeHandle(handle)
}
