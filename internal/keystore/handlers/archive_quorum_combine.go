// archive_quorum_combine.go — quorum reconstruction + Group DEK re-grant.
//
// This is the terminal step of the org archive-key admin quorum (Shamir N-of-M
// break-glass) flow: the org archive private key is Shamir-split across M admin
// devices (archive_quorum_split.go) and reconstructed only inside the
// coordinator's Keeper during a recovery session (archive_quorum_session.go).
// Here the reconstructed key unwraps an OLD Group DEK and re-grants it to the
// current members.
//
// Key-material discipline: no reconstructed private key, raw share, or raw
// Group DEK is ever in a response — the same raw-free discipline as the other
// admin composite actions. Reconstructed material lives only in memguard
// buffers or byte slices wiped (secure.Zeroize) before returning; the response
// carries only the new per-recipient wraps.

package handlers

import (
	"encoding/base64"
	"fmt"
	"time"

	"github.com/awnumar/memguard"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/secure"
)

// HandleArchiveQuorumCombineAndRewrap reconstructs the archive private key from
// re-wrapped shares, unwraps the OLD Group DEK with it, and re-wraps the DEK to
// the target members. All reconstructed key material is wiped before the
// response, which carries only the new per-recipient wraps.
func HandleArchiveQuorumCombineAndRewrap(d Deps, req proto.ArchiveQuorumCombineAndRewrapRequest) proto.BaseResponse {
	if err := req.ValidateWrappingAlg(); err != nil {
		return errs.Response(err)
	}
	deny := func() proto.BaseResponse {
		return errs.CodeResponse(errs.ErrCodeNotFound, "archive combine unavailable")
	}
	if req.Decision == nil {
		return deny()
	}
	context, _, _, err := combineRewrapCommitments(d, req)
	if err != nil {
		return commitmentFailure(d, err, deny())
	}
	var deadline time.Time
	var ownerErr error
	locked := false
	err = withArchiveSessionSlotLock(d, func() error {
		locked = true
		var verifyErr error
		deadline, verifyErr = verifyGroupRewrapBeforeConsume(d, *req.Decision, context, func() error {
			// Signature, device and live server binding checks have passed.
			// Hold the slot lock until the verified challenge is consumed.
			slot, err := inspectArchiveSessionSlotLocked(d, req.GrantContext.OrgID, nil)
			if err == nil {
				var owner archiveSessionOwner
				owner, err = archiveSessionCaller(d, slot)
				if err == nil && owner.account != req.Decision.AccountID {
					err = errArchiveSessionLogin
				}
			}
			ownerErr = err
			return err
		})
		return verifyErr
	})
	if !locked {
		return archiveSessionLockFailure()
	}
	if ownerErr != nil {
		return archiveOwnerRefusal(ownerErr)
	}
	if err != nil {
		return deny()
	}
	response := combineArchiveForAccount(d, req.GrantContext.OrgID, req.Decision.AccountID, req)
	now := d.Now()
	if response.Success && (now.Unix() >= req.Decision.ExpiresAt || !now.Before(deadline)) {
		return deny()
	}
	return response
}

func combineArchiveForAccount(d Deps, orgID, decisionAccount string, req proto.ArchiveQuorumCombineAndRewrapRequest) proto.BaseResponse {
	d.Logger.Println("archive quorum combine and rewrap processing...")

	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}

	recipients := req.Recipients
	accounts := make([]accountRecipient, len(recipients))
	checks := make([]peerKeyPinCheck, len(recipients))
	for i, recipient := range recipients {
		account, err := resolveAccountRecipient(d, req.OwnerAccountID, listedRecipient(recipient))
		if err != nil {
			return recipientFailure(d, err, fmt.Sprintf("recipient public key [%d]", i), "recipients.public_key")
		}
		accounts[i] = account
		checks[i] = peerKeyPinCheck{
			accountID:             archiveRegrantPinAccount(account),
			recipient:             account,
			observed:              crypto.AccountKeyFingerprint([]byte(recipient.PublicKey)),
			publicKey:             recipient.PublicKey,
			statements:            recipient.RotationStatements,
			enrollmentEvidence:    recipient.EnrollmentEvidence,
			encryptionKeyEvidence: recipient.EncryptionKeyEvidence,
		}
	}
	// Every recipient is judged before the archive key is reassembled, so a
	// refusal leaves nothing half granted and no key material ever opened.
	if _, pinResp, ok := enforcePeerKeyPins(d, req.OwnerAccountID, checks); !ok {
		return pinResp
	}
	targets := make([]*crypto.EncryptionPublicKey, len(accounts))
	for i, account := range accounts {
		var err error
		if targets[i], err = account.encryptionKey(); err != nil {
			return encryptionKeyNotVouched(d)
		}
	}

	wrappedOldDEK, err := base64.StdEncoding.DecodeString(req.WrappedOldDEKB64)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeValidation, "failed to decode wrapped_old_dek_b64: "+err.Error())
	}

	// Only orgID's own session slot is read; a session of another
	// organization on this device, or the legacy device-wide slot, never is.
	// Reading it is its use: an expired slot is refused and deleted here, one
	// without a trusted expiry is refused and kept.
	sessionBuf, sessionSlot, err := openArchiveSessionSlot(d, orgID, decisionAccount)
	if err != nil {
		return archiveSessionSlotResponse(err)
	}
	defer sessionBuf.Destroy()

	sessionPriv, err := crypto.ParsePrivateKey(string(sessionBuf.Bytes()))
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "failed to parse session private key: "+err.Error())
	}

	// Unwrap + deserialize each re-wrapped share.
	shares := make([]crypto.Share, 0, len(req.RewrappedShares))
	defer func() {
		for _, sh := range shares {
			secure.Zeroize(sh.Y)
		}
	}()
	for i, s := range req.RewrappedShares {
		raw, unwrapErr := crypto.HybridUnwrap(sessionPriv, s.WrappingAlg, s.WrappedKey, s.Ciphertext)
		if unwrapErr != nil {
			return errs.CodeResponse(errs.ErrCodeCryptoFailure,
				fmt.Sprintf("rewrapped share %d unwrap failed: %v", i, unwrapErr))
		}
		share, dsErr := crypto.DeserializeShare(raw)
		secure.Zeroize(raw)
		if dsErr != nil {
			return errs.CodeResponse(errs.ErrCodeValidation,
				fmt.Sprintf("rewrapped share %d malformed: %v", i, dsErr))
		}
		shares = append(shares, share)
	}

	secretBytes, err := crypto.CombineShares(shares)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "shamir combine failed: "+err.Error())
	}
	archiveBuf := memguard.NewBufferFromBytes(secretBytes)
	defer archiveBuf.Destroy()

	archivePriv, err := crypto.ParsePrivateKey(string(archiveBuf.Bytes()))
	if err != nil {
		// Below threshold or tampered shares reconstruct a wrong secret that is
		// not a valid PEM key — a well-formed failure signal, no leak.
		return errs.CodeResponse(errs.ErrCodeCryptoFailure,
			"reconstructed archive key failed to parse (insufficient or invalid shares)")
	}

	groupDEK, err := unwrapGrant(archivePriv, wrappedOldDEK, req.WrappingAlg, req.GrantContext)
	if err != nil {
		return grantOpenFailure(req.GrantContext, err)
	}
	defer secure.Zeroize(groupDEK)

	if len(groupDEK) != 32 {
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "unexpected group dek length (want 32)")
	}

	grants := make([]proto.QuorumRewrapGrant, len(targets))
	for i, pk := range targets {
		enc, encErr := wrapGrant(pk, groupDEK, req.GrantContext)
		if encErr != nil {
			return errs.CodeResponse(errs.ErrCodeCryptoFailure,
				fmt.Sprintf("re-wrap for recipient %d failed: %v", i, encErr))
		}
		grants[i] = proto.QuorumRewrapGrant{
			RecipientFingerprint: fingerprintBase64Public(recipients[i].PublicKey),
			EncryptedGroupDEKB64: base64.StdEncoding.EncodeToString(enc),
			WrappingAlg:          string(pk.WrapAlgorithm()),
		}
	}

	// Refusal at the moment of use covers the output too: while the key was
	// out of the lock the slot may have expired, been shortened, ended,
	// discarded or replaced. Only the same key, still trusted and not
	// expired now, lets the grants out.
	archiveCombineBeforeOutputCheck()
	if err := recheckArchiveSessionSlotForOutput(d, orgID, sessionSlot); err != nil {
		clear(grants)
		return archiveSessionSlotResponse(err)
	}

	d.Logger.Printf("archive quorum combine and rewrap successful: %d grants (raw key material wiped)", len(grants))
	return proto.BaseResponse{Success: true, Data: proto.ArchiveQuorumCombineAndRewrapResponseData{Grants: grants}}
}

// archiveCombineBeforeOutputCheck runs after the grants are built and
// before the slot is checked again for output. A variable only so tests
// can run another session action at exactly that point.
var archiveCombineBeforeOutputCheck = func() {}
