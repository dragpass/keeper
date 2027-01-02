// mls_leaf.go — the MLS leaf declaration: producing one (mls_leaf_declare) and
// checking one (VerifyLeafDeclaration).
//
// Contract: docs/protocol.md "MLS leaf declaration and leaf verification".

package handlers

import (
	"bytes"
	"encoding/base64"
	"errors"

	"github.com/dragpass/keeper/internal/keystore/chatstate"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/keytransparency"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/secure"
)

// HandleMLSLeafDeclare mints a leaf key for this device and signs a
// declaration for it, into the pending slot.
//
// enroll needs no active key. rotate is accepted with or without one: with none it is a takeover
// (design M4.4), a new machine, a reinstall or a device after
// reset_device_identity replacing whichever device holds the account's live
// declaration. Either way the new key and its declaration are written to the
// pending slot and the active slot is not touched, so a declaration the server
// never accepts cannot replace the one peers hold. mls_leaf_promote makes it
// active.
//
// A rotate without a local leaf is not a wider door than a rotate with one.
// What makes any declaration speak for the account is the account key's
// signature over it, and signing requires the account private key in this
// device's keyring (the same getSigningPrivateKeySecure every declaration goes
// through). A device holding that key could already enroll a leaf of its own,
// so letting it rotate lets it do nothing it could not; and nothing about the
// old device's leaf is needed or touched here. Whether the new declaration
// supersedes another device's is the server's decision to accept and every
// peer's §5.3 freshness check to enforce, not this device's.
//
// While a pending entry exists, every declare returns that entry's declaration
// and mints nothing — whatever the challenge, reason or window of the retry.
// That is what makes a lost response harmless: the retry returns the key the
// server may already have accepted rather than a second one. It returns the
// stored bytes, signature included, and never re-signs: RSA-PSS is randomized,
// so a second signature would be a second declaration to the server.
// mls_leaf_abort is the only way to discard the pending entry.
//
// A stored key for any other (account, device) is refused: rebinding it would
// let one device's key speak for another, and the way out is
// reset_device_identity.
//
// An entry whose declaration is of an earlier extension version
// (keychain.MLSLeafKey.HasEarlierDeclaration) is a leaf this device no longer
// has: an active one does not stand in the way of an enroll, and a pending one
// is not returned but replaced.
//
// The gate is the server signature plus a challenge bound to this purpose,
// account and device (requireMLSLeafChallenge); both run before the lock is
// taken. Everything from reading the slots to saving pending runs under
// keychain.WithMLSLeafLock, because two Keeper processes declaring at once
// would otherwise each mint a key and each return a different one.
func HandleMLSLeafDeclare(d Deps, req proto.MLSLeafDeclareRequest) proto.BaseResponse {
	d.Logger.Println("mls leaf declare request processing...")

	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}
	if ok, resp := verifyServerSig(d, req.ChallengeToken, req.ServerSignature, req.ServerKeyVersion, "mls leaf declare"); !ok {
		return resp
	}
	if resp, ok := requireMLSLeafChallenge(d, req); !ok {
		return resp
	}
	if rotatedAtTooFarAhead(d, req.NotBefore) {
		return errs.CodeResponse(errs.ErrCodeValidation, "not_before is too far in the future")
	}

	var (
		resp   proto.BaseResponse
		minted bool
	)
	lockErr := keychain.WithMLSLeafLock(d.Store, func() error {
		resp, minted = declareLocked(d, req)
		return nil
	})
	if lockErr != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "mls leaf lock could not be acquired")
	}
	if resp.Success {
		d.Logger.Printf("mls leaf declare successful (reason=%s, new key=%t)", req.Reason, minted)
	}
	return resp
}

// declareLocked is the critical section. Every keychain call in it reads or
// writes one slot directly; none of them takes WithMLSLeafLock, which would
// deadlock here (TestMLSLeafLifecycle_HoldsTheLockWithoutReentering).
func declareLocked(d Deps, req proto.MLSLeafDeclareRequest) (proto.BaseResponse, bool) {
	active, pending, resp, ok := loadMLSLeafSlots(d)
	if !ok {
		return resp, false
	}
	defer wipeMLSLeafSlots(active, pending)

	for _, stored := range []*keychain.MLSLeafKey{active, pending} {
		if stored != nil && (stored.AccountID != req.AccountID || stored.DeviceID != req.DeviceID) {
			return errs.CodeResponse(errs.ErrCodeValidation,
				"an mls leaf key for a different account or device is stored; reset_device_identity first"), false
		}
	}
	if currentLeaf(pending) != nil {
		decl, err := storedMLSLeafDeclaration(*pending)
		if err != nil {
			return errs.CodeResponse(errs.ErrCodeStorageFailure, "pending mls leaf declaration is unreadable"), false
		}
		return proto.BaseResponse{Success: true, Data: proto.MLSLeafDeclareResponseData{MLSLeafDeclaration: decl}}, false
	}

	if req.NotAfter <= d.Now().Unix() {
		return errs.CodeResponse(errs.ErrCodeValidation, "not_after has already passed"), false
	}
	if req.Reason == proto.MLSLeafReasonEnroll && currentLeaf(active) != nil {
		return errs.CodeResponse(errs.ErrCodeValidation, "an mls leaf key is already active; rotate to replace it"), false
	}

	accountPriv, err := getSigningPrivateKeySecure(d.Store)
	if err != nil {
		return activeKeyFailure(err, errs.CodeResponse(errs.ErrCodeNotFound, "account keypair not found (signup required first)")), false
	}
	defer accountPriv.Destroy()
	accountPublicKeyPEM, err := keychain.GetPublicKey(d.Store)
	if err != nil || accountPublicKeyPEM == "" {
		return errs.CodeResponse(errs.ErrCodeNotFound, "account public key not found (signup required first)"), false
	}

	public, secret, err := crypto.MLSLeafKey.Generate(d.Random())
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeInternal, "mls leaf key generation failed"), false
	}
	defer secure.Zeroize(secret)
	fingerprint, err := crypto.MLSLeafSignatureKeyFingerprint(public)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeInternal, "mls leaf key fingerprint failed"), false
	}
	declaration := proto.MLSLeafDeclaration{
		AccountID:               req.AccountID,
		DeviceID:                req.DeviceID,
		SignatureKey:            base64.StdEncoding.EncodeToString(public),
		SignatureKeyAlg:         string(crypto.MLSLeafKey.Algorithm()),
		SignatureKeyFingerprint: fingerprint,
		NotBefore:               req.NotBefore,
		NotAfter:                req.NotAfter,
		Reason:                  req.Reason,
	}
	declaration.Signature, err = signDataSecure(accountPriv, declaration.Canonical())
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "mls leaf declaration signing failed"), false
	}
	extension, err := proto.EncodeMLSLeafExtension(declaration, accountPublicKeyPEM)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeInternal, "mls leaf declaration could not be encoded"), false
	}
	if pending != nil {
		// Only an earlier entry is left here, and the write below replaces
		// it. Its staged log statement is filed under its key and would stay
		// behind.
		if err := dropPendingMLSLeafStatement(d, *pending); err != nil {
			return errs.CodeResponse(errs.ErrCodeStorageFailure, "the earlier pending mls leaf could not be replaced"), false
		}
	}
	if err := keychain.SaveMLSLeafPending(d.Store, keychain.MLSLeafKey{
		AccountID:   req.AccountID,
		DeviceID:    req.DeviceID,
		SecretKey:   secret,
		PublicKey:   public,
		Declaration: extension,
	}); err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "mls leaf key could not be stored"), false
	}
	canonical, err := keytransparency.EncodeMLSLeafBindingStatement(declaration, accountPublicKeyPEM)
	pendingEventID, idErr := keychain.PendingKeyTransparencyEventID([]byte(declaration.SignatureKey))
	if err == nil {
		err = idErr
	}
	if err == nil {
		err = keychain.StageKeyTransparencyEvent(d.Store, declaration.AccountID, pendingEventID, canonical)
	}
	if err != nil {
		_, _ = keychain.DeleteMLSLeafPending(d.Store)
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "mls leaf statement could not be recorded locally"), false
	}
	return proto.BaseResponse{Success: true, Data: proto.MLSLeafDeclareResponseData{MLSLeafDeclaration: declaration}}, true
}

// HandleMLSLeafPromote makes the pending entry active once ariadne's signed
// acceptance names it.
//
// The token must name exactly the pending entry — account, device,
// fingerprint, not_before and not_after. Then pending is copied over active in
// one keyring write, and the pending slot is emptied. A token naming the
// current active entry instead is a duplicate promote (a retry after a lost
// response) and succeeds without writing. Anything else is refused and changes
// nothing.
//
// The pending slot is emptied after the active write, as a second step. A
// crash between the two leaves a pending entry identical to the active one;
// loadMLSLeafSlots recognises that and drops it, so it never reads as a
// declaration still waiting for the server.
//
// Before either, every KeyPackage pool entry not minted under the promoted
// leaf is deleted (chatstate.DropKeyPackagesExcept). A KeyPackage embeds its
// leaf, and the server stops serving the previous leaf's unconsumed ones once
// the new declaration supersedes it, so both sides drop them together. A
// Welcome already on its way to one of them fails with
// CHAT_MLS_WELCOME_UNUSABLE and the inviter invites again.
//
// The pool goes first and the active slot second, under the same lock.
// A failed pool write returns before the keyring is touched: pending is still
// pending and a retry of the same acceptance runs the whole promote again.
// A crash after the pool write and before the active write leaves the old leaf
// active with its entries already gone. That is the harmless direction: the
// server no longer serves those KeyPackages, anything generated meanwhile is
// dropped by the retry, and no join can combine the new leaf with a
// KeyPackage of the old one. The other order would leave exactly that
// combination on disk — the new leaf active beside the old leaf's entries —
// until something retried a promote that already reads as done.
func HandleMLSLeafPromote(d Deps, req proto.MLSLeafPromoteRequest) proto.BaseResponse {
	d.Logger.Println("mls leaf promote request processing...")

	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}
	if ok, resp := verifyServerSig(d, req.AcceptanceToken, req.ServerSignature, req.ServerKeyVersion, "mls leaf promote"); !ok {
		return resp
	}
	accepted, err := proto.ParseMLSLeafAccepted(req.AcceptanceToken)
	if err != nil {
		return errs.Response(err)
	}

	var resp proto.BaseResponse
	lockErr := keychain.WithMLSLeafLock(d.Store, func() error {
		resp = promoteLocked(d, accepted)
		return nil
	})
	if lockErr != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "mls leaf lock could not be acquired")
	}
	if resp.Success {
		d.Logger.Printf("mls leaf promote successful (promoted=%t)", resp.Data.(proto.MLSLeafPromoteResponseData).Promoted)
	}
	return resp
}

func promoteLocked(d Deps, accepted proto.MLSLeafAccepted) proto.BaseResponse {
	active, pending, resp, ok := loadMLSLeafSlots(d)
	if !ok {
		return resp
	}
	defer wipeMLSLeafSlots(active, pending)
	// An acceptance can only name a current entry; an earlier active one is
	// overwritten like any other.
	active, pending = currentLeaf(active), currentLeaf(pending)

	if pending != nil {
		decl, err := storedMLSLeafDeclaration(*pending)
		if err != nil {
			return errs.CodeResponse(errs.ErrCodeStorageFailure, "pending mls leaf declaration is unreadable")
		}
		if accepted.Names(decl) {
			pendingEventID, err := keychain.PendingKeyTransparencyEventID([]byte(decl.SignatureKey))
			if err != nil || keychain.PromoteKeyTransparencyEvent(d.Store, pendingEventID) != nil {
				return errs.CodeResponse(errs.ErrCodeStorageFailure, "accepted mls leaf statement could not be recorded locally")
			}
			dropped, err := chatstate.DropKeyPackagesExcept(d.Store, pending.AccountID, decl.SignatureKeyFingerprint, d.Now())
			if err != nil {
				d.Logger.Println("mls leaf promote: the previous leaf's key packages could not be dropped")
				return errs.CodeResponse(errs.ErrCodeStorageFailure,
					"the previous leaf's key packages could not be dropped; nothing was promoted")
			}
			if dropped > 0 {
				d.Logger.Printf("mls leaf promote: dropped %d key packages of the previous leaf", dropped)
			}
			if err := keychain.SaveMLSLeafKey(d.Store, *pending); err != nil {
				return errs.CodeResponse(errs.ErrCodeStorageFailure, "mls leaf key could not be promoted")
			}
			if _, err := keychain.DeleteMLSLeafPending(d.Store); err != nil {
				d.Logger.Println("mls leaf promote: the pending slot could not be emptied; it now equals the active one")
			}
			return proto.BaseResponse{Success: true, Data: proto.MLSLeafPromoteResponseData{
				Promoted: true, Fingerprint: decl.SignatureKeyFingerprint,
			}}
		}
	}
	if active != nil {
		decl, err := storedMLSLeafDeclaration(*active)
		if err != nil {
			return errs.CodeResponse(errs.ErrCodeStorageFailure, "active mls leaf declaration is unreadable")
		}
		if accepted.Names(decl) {
			pendingEventID, err := keychain.PendingKeyTransparencyEventID([]byte(decl.SignatureKey))
			if err != nil || keychain.PromoteKeyTransparencyEvent(d.Store, pendingEventID) != nil {
				return errs.CodeResponse(errs.ErrCodeStorageFailure, "accepted mls leaf statement could not be recorded locally")
			}
			return proto.BaseResponse{Success: true, Data: proto.MLSLeafPromoteResponseData{
				Promoted: false, Fingerprint: decl.SignatureKeyFingerprint,
			}}
		}
	}
	return errs.CodeResponse(errs.ErrCodeValidation, "acceptance_token names neither the pending nor the active mls leaf")
}

// HandleMLSLeafAbort discards the pending entry the caller names, for the
// sign-in it names. The active entry is never touched.
//
// Not being behind the account online decision does not free it from the
// local binding (lv78): under the leaf lock it deletes only when the account
// binding is the caller's account, signed in, at the generation the caller
// saw, and the pending entry still holds the named key and belongs to that
// account and this device. Otherwise nothing is deleted: a stale App after a
// sign-out or another sign-in, an abort decided on an older status that would
// drop a newer pending leaf, or one landing after the named leaf was
// promoted. The chat login generation is the gate's to check
// (chatLoginAdmission).
func HandleMLSLeafAbort(d Deps, req proto.MLSLeafAbortRequest) proto.BaseResponse {
	d.Logger.Println("mls leaf abort request processing...")
	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}
	var resp proto.BaseResponse
	lockErr := keychain.WithMLSLeafLock(d.Store, func() error {
		binding, device, refusal, ok := currentLeafBinding(d, req.AccountID)
		if !ok {
			resp = refusal
			return nil
		}
		if binding.Generation != req.BindingGeneration {
			resp = leafBindingRefused()
			return nil
		}
		active, pending, failure, ok := loadMLSLeafSlots(d)
		if !ok {
			resp = failure
			return nil
		}
		defer wipeMLSLeafSlots(active, pending)
		if pending == nil || pending.AccountID != binding.AccountID || pending.DeviceID != device {
			resp = pendingChanged()
			return nil
		}
		if fp, err := crypto.MLSLeafSignatureKeyFingerprint(pending.PublicKey); err != nil || fp != req.PendingSignatureKeyFingerprint {
			resp = pendingChanged()
			return nil
		}
		// The declaration is not needed to remove the entry, but one that is
		// damaged, rather than of an earlier version, stays for the caller to
		// see.
		if !pending.HasEarlierDeclaration() {
			if _, err := storedMLSLeafDeclaration(*pending); err != nil {
				resp = errs.CodeResponse(errs.ErrCodeStorageFailure, "pending mls leaf declaration is unreadable")
				return nil
			}
		}
		if dropPendingMLSLeafStatement(d, *pending) != nil {
			resp = errs.CodeResponse(errs.ErrCodeStorageFailure, "pending mls leaf key could not be removed")
			return nil
		}
		if _, err := keychain.DeleteMLSLeafPending(d.Store); err != nil {
			resp = errs.CodeResponse(errs.ErrCodeStorageFailure, "pending mls leaf key could not be removed")
			return nil
		}
		resp = proto.BaseResponse{Success: true, Data: proto.MLSLeafAbortResponseData{Aborted: true}}
		return nil
	})
	if lockErr != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "mls leaf lock could not be acquired")
	}
	if resp.Success {
		d.Logger.Println("mls leaf abort successful")
	}
	return resp
}

func pendingChanged() proto.BaseResponse {
	return errs.CodeResponse(errs.ErrCodeChatMLSLeafPendingChanged, "the named pending mls leaf is not this sign-in's pending entry")
}

func leafBindingRefused() proto.BaseResponse {
	return errs.CodeResponse(errs.ErrCodeChatMLSLeafBindingStale, "the account binding is not the caller's current sign-in")
}

// currentLeafBinding is the account binding a leaf call may act under: present,
// signed in, for account, with a generation, on a device with an id. The
// caller holds the leaf lock, which is also the lock the binding is written
// under, so it cannot change before the caller's write.
func currentLeafBinding(d Deps, account string) (keychain.AccountBinding, string, proto.BaseResponse, bool) {
	binding, found, err := keychain.GetAccountBinding(d.Store)
	if err != nil {
		return keychain.AccountBinding{}, "", errs.CodeResponse(errs.ErrCodeStorageFailure, "account binding is unreadable"), false
	}
	if !found || binding.SignedOut || binding.Generation == 0 || binding.AccountID != account {
		return keychain.AccountBinding{}, "", leafBindingRefused(), false
	}
	device, found, err := keychain.GetDeviceID(d.Store)
	if err != nil {
		return keychain.AccountBinding{}, "", errs.CodeResponse(errs.ErrCodeStorageFailure, "device id is unreadable"), false
	}
	if !found || device == "" {
		return keychain.AccountBinding{}, "", leafBindingRefused(), false
	}
	return binding, device, proto.BaseResponse{}, true
}

// dropPendingMLSLeafStatement removes the log statement declare staged with a
// pending entry. It is filed under the declaration's signature_key, which is
// the Base64 of the stored public key, so this works for an entry whose
// declaration this Keeper does not read. Absence is not an error.
func dropPendingMLSLeafStatement(d Deps, pending keychain.MLSLeafKey) error {
	id, err := keychain.PendingKeyTransparencyEventID([]byte(base64.StdEncoding.EncodeToString(pending.PublicKey)))
	if err != nil {
		return err
	}
	return keychain.DeletePendingKeyTransparencyEvent(d.Store, id)
}

// HandleMLSLeafStatus reports which entries exist, by signature key
// fingerprint and validity window. No secret, and no declaration, leaves
// through it. A pending entry the server will no longer accept is reported
// like any other; whether to abort it is the caller's decision.
//
// It answers only for the caller's account while that account's binding is
// signed in, names the binding's generation for a later abort, and reports
// only records of that account and this device (lv78). An entry whose
// declaration is of an earlier extension version is reported as absent, which
// is what leads the caller to declare a new leaf.
func HandleMLSLeafStatus(d Deps, req proto.MLSLeafStatusRequest) proto.BaseResponse {
	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}
	var resp proto.BaseResponse
	lockErr := keychain.WithMLSLeafLock(d.Store, func() error {
		binding, device, refusal, ok := currentLeafBinding(d, req.AccountID)
		if !ok {
			resp = refusal
			return nil
		}
		active, pending, failure, ok := loadMLSLeafSlots(d)
		if !ok {
			resp = failure
			return nil
		}
		defer wipeMLSLeafSlots(active, pending)
		data := proto.MLSLeafStatusResponseData{AccountID: binding.AccountID, BindingGeneration: binding.Generation}
		if active != nil && (active.AccountID != binding.AccountID || active.DeviceID != device) {
			active = nil
		}
		if pending != nil && (pending.AccountID != binding.AccountID || pending.DeviceID != device) {
			pending = nil
		}
		active, pending = currentLeaf(active), currentLeaf(pending)
		if active != nil {
			decl, err := storedMLSLeafDeclaration(*active)
			if err != nil {
				resp = errs.CodeResponse(errs.ErrCodeStorageFailure, "active mls leaf declaration is unreadable")
				return nil
			}
			data.HasActive = true
			data.ActiveFingerprint = decl.SignatureKeyFingerprint
			data.ActiveNotAfter = decl.NotAfter
		}
		if pending != nil {
			decl, err := storedMLSLeafDeclaration(*pending)
			if err != nil {
				resp = errs.CodeResponse(errs.ErrCodeStorageFailure, "pending mls leaf declaration is unreadable")
				return nil
			}
			data.HasPending = true
			data.PendingFingerprint = decl.SignatureKeyFingerprint
			data.PendingNotBefore = decl.NotBefore
			data.PendingNotAfter = decl.NotAfter
		}
		resp = proto.BaseResponse{Success: true, Data: data}
		return nil
	})
	if lockErr != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "mls leaf lock could not be acquired")
	}
	return resp
}

// loadMLSLeafSlots reads both slots; the caller holds the lock. A nil pointer
// is an empty slot. A pending entry holding the active key is what an
// interrupted promote leaves behind, and it is removed here rather than
// reported, so it can never be mistaken for a declaration the server has not
// seen.
func loadMLSLeafSlots(d Deps) (active, pending *keychain.MLSLeafKey, resp proto.BaseResponse, ok bool) {
	a, foundActive, err := keychain.GetMLSLeafKey(d.Store)
	if err != nil {
		return nil, nil, errs.CodeResponse(errs.ErrCodeStorageFailure, "mls leaf key record is unreadable"), false
	}
	p, foundPending, err := keychain.GetMLSLeafPending(d.Store)
	if err != nil {
		secure.Zeroize(a.SecretKey)
		return nil, nil, errs.CodeResponse(errs.ErrCodeStorageFailure, "pending mls leaf key record is unreadable"), false
	}
	if foundActive {
		active = &a
	}
	if foundPending {
		pending = &p
	}
	if active != nil && pending != nil && bytes.Equal(active.PublicKey, pending.PublicKey) {
		if _, err := keychain.DeleteMLSLeafPending(d.Store); err != nil {
			secure.Zeroize(a.SecretKey)
			secure.Zeroize(p.SecretKey)
			return nil, nil, errs.CodeResponse(errs.ErrCodeStorageFailure, "pending mls leaf key could not be removed"), false
		}
		secure.Zeroize(p.SecretKey)
		pending = nil
	}
	return active, pending, proto.BaseResponse{}, true
}

// currentLeaf is slot, or nil for an empty one and for one whose declaration
// is of an earlier extension version.
func currentLeaf(slot *keychain.MLSLeafKey) *keychain.MLSLeafKey {
	if slot == nil || slot.HasEarlierDeclaration() {
		return nil
	}
	return slot
}

func wipeMLSLeafSlots(slots ...*keychain.MLSLeafKey) {
	for _, slot := range slots {
		if slot != nil {
			secure.Zeroize(slot.SecretKey)
		}
	}
}

// storedMLSLeafDeclaration reads back the declaration a record carries,
// through the same strict decoder a peer's verifier uses.
func storedMLSLeafDeclaration(key keychain.MLSLeafKey) (proto.MLSLeafDeclaration, error) {
	ext, err := decodeMLSLeafExtension(key.Declaration)
	if err != nil {
		return proto.MLSLeafDeclaration{}, err
	}
	return ext.Declaration, nil
}

// mlsLeafChallengeClockSkewSeconds matches the future-issue tolerance of the
// chat permits (chatStatePermitClockSkewSeconds). The token carries no issue
// time, but the issuer sets expires_at to it plus the TTL, so an expiry further
// out than TTL + skew is a token issued in the future.
const mlsLeafChallengeClockSkewSeconds = 5

// requireMLSLeafChallenge binds the verified token to this request. Expiry has
// no grace, as with the chat permits: at expires_at the token is dead.
func requireMLSLeafChallenge(d Deps, req proto.MLSLeafDeclareRequest) (proto.BaseResponse, bool) {
	return requirePurposeChallenge(d, req.ChallengeToken, req.AccountID, req.DeviceID,
		proto.ParseMLSLeafChallenge, proto.MLSLeafChallengeTTLSeconds)
}

// requirePurposeChallenge is the rule both MLS challenges share, after the
// server signature has verified: parse holds the exact field count, domain and
// version; then the request's account and device, and an expiry that has not
// passed on the Keeper clock nor lies further out than TTL + skew.
func requirePurposeChallenge(
	d Deps, token, accountID, deviceID string,
	parse func(string) (proto.MLSLeafChallenge, error), ttlSeconds int64,
) (proto.BaseResponse, bool) {
	challenge, err := parse(token)
	if err != nil {
		return errs.Response(err), false
	}
	if challenge.AccountID != accountID || challenge.DeviceID != deviceID {
		return errs.CodeResponse(errs.ErrCodeValidation, "challenge_token was issued for a different account or device"), false
	}
	now := d.Now().Unix()
	if now >= challenge.ExpiresAt {
		return errs.CodeResponse(errs.ErrCodeValidation, "challenge_token has expired"), false
	}
	if challenge.ExpiresAt > now+ttlSeconds+mlsLeafChallengeClockSkewSeconds {
		return errs.CodeResponse(errs.ErrCodeValidation, "challenge_token expires too far in the future"), false
	}
	return proto.BaseResponse{}, true
}

// VerifyLeafDeclaration checks a declaration against the account key it claims
// to be signed by. The caller is responsible for that key being the pinned one
// (§5.3 steps 3–4) and for comparing account_id / device_id / fingerprint with
// the leaf's credential and signature key (steps 6–7); this is step 5.
//
// The fingerprint is recomputed from the declared key rather than trusted, for
// the same reason verifyRotationStatement recomputes its own: otherwise a
// declaration could vouch for one key while carrying another.
func VerifyLeafDeclaration(decl proto.MLSLeafDeclaration, accountPublicKey *crypto.SigningPublicKey) error {
	if accountPublicKey == nil {
		return errors.New("mls leaf declaration has no account key to verify against")
	}
	if err := decl.Validate(); err != nil {
		return err
	}
	signatureKey, err := base64.StdEncoding.DecodeString(decl.SignatureKey)
	if err != nil {
		return errors.New("mls leaf declaration signature_key is not Base64")
	}
	fingerprint, err := crypto.MLSLeafSignatureKeyFingerprint(signatureKey)
	if err != nil {
		return errors.New("mls leaf declaration signature_key is not a raw Ed25519 public key")
	}
	if fingerprint != decl.SignatureKeyFingerprint {
		return errors.New("mls leaf declaration fingerprint does not match its signature_key")
	}
	signature, err := base64.StdEncoding.DecodeString(decl.Signature)
	if err != nil {
		return errors.New("mls leaf declaration signature is not Base64")
	}
	if err := crypto.VerifySignature(accountPublicKey, decl.Canonical(), signature); err != nil {
		return errors.New("mls leaf declaration signature does not verify")
	}
	return nil
}
