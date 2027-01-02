// peer_key_chain_evaluate.go — judging a peer's key without wrapping to it
// (account key trust v1).
//
// Why this exists. The pin only advanced to `rotated` inside a wrap, and the
// SPA blocks all four wrap entry points — invite, DEK rotation, retained
// backfill, DM open — while the pinned fingerprint differs from the key the
// server is serving. A peer who rotated legitimately therefore locked the org:
// the signed chain that explains the change existed, and there was no call
// that could put it in front of the Keeper. The blocked banner offered two
// ways out and both were wrong. Out-of-band verify asks a human to redo work
// a signature already did, lands on `verified` instead of `rotated`, and drops
// last_rotation_fingerprint, erasing the "this key changed" signal — and the
// same button launders a genuine substitution just as readily. Forget deletes
// the pin so the next wrap is TOFU, which is throwing the protection away.
//
// So the fix is a call that judges without wrapping. It takes the same inputs
// the wrap path takes, runs the same evaluatePeerKeyTrust, and persists the
// same record. There is no second state machine here and there must not be
// one: the point of the action is that the wrap's answer and this answer are
// the same answer.
//
// It does not widen what a local caller can do. Anyone who can reach the
// Keeper's stdio loop can already call dek_rewrap_for_member with exactly
// these fields, which runs this same evaluation before it produces anything.
// What this removes is the need to hold a wrapped Group DEK in order to ask
// the question — not a check.
//
// Strict mode deliberately does not apply here; the reasoning is on the
// applyPeerKeyPolicy call site below.
//
// Contract: docs/protocol.md "Peer account key pins (account key trust v1)".

package handlers

import (
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/keytransparency"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// HandlePeerKeyChainEvaluate runs the trust state machine for one peer and
// reports the verdict.
func HandlePeerKeyChainEvaluate(d Deps, req proto.PeerKeyChainEvaluateRequest) proto.BaseResponse {
	d.Logger.Println("peer key chain evaluate request processing...")

	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}

	if req.RequireTransparency {
		trust, err := usableTrust(d)
		if err != nil {
			return keyTransparencyRefusal(d, err)
		}
		if trust == nil || trust.ConfigDigest == "" {
			return keyTransparencyRefusal(d, keytransparency.ErrTrustInvalid)
		}
	}

	if resp, ok := requirePeerKeyOwner(d, req.OwnerAccountID); !ok {
		return resp
	}

	// Parse before hashing, the way peer_key_pin_verify does: a string that
	// opens with a PEM header but holds no key must fail as a bad key rather
	// than settle as a fingerprint.
	if _, err := crypto.AccountSigningKey.ParsePublic(req.PublicKey); err != nil {
		d.Logger.Printf("peer key chain evaluate error: failed to parse public key: %v", err)
		return errs.CodeResponse(errs.ErrCodeValidation, "failed to parse public key: "+err.Error())
	}
	// Hashed over the PEM exactly as it arrived, not over a re-serialization
	// of the parsed key — the same bytes the wrap path hashes, so the two
	// cannot drift.
	observed := crypto.AccountKeyFingerprint([]byte(req.PublicKey))

	withEncryptionKey := req.EncryptionPublicKey != ""
	var recipient accountRecipient
	if withEncryptionKey {
		var err error
		recipient, err = resolveAccountRecipient(d, req.OwnerAccountID, namedRecipient{
			accountID: req.AccountID, publicKey: req.PublicKey,
			encryptionPublicKey: req.EncryptionPublicKey, encryptionKeySignature: req.EncryptionKeySignature,
		})
		if err != nil {
			return recipientFailure(d, err, "public key", "public_key")
		}
		if req.AccountID == req.OwnerAccountID && recipient.own == nil {
			d.Logger.Println("peer key chain evaluate refused: another signing key under this Keeper's own account")
			return errs.CodeResponse(errs.ErrCodePeerKeyChanged, "public_key is not this Keeper's own signing key")
		}
	}

	existing, err := loadPeerKeyPin(d.Store, req.OwnerAccountID, req.AccountID)
	if err != nil {
		d.Logger.Printf("peer key chain evaluate error: failed to read pin: %v", err)
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "failed to read peer key pin: "+err.Error())
	}
	// A caller that requires transparency asks for the log proof itself, so
	// it gets the full evaluation for its own account too.
	if recipient.own != nil && !req.RequireTransparency {
		return evaluateOwnEncryptionKey(d, recipient, existing, observed)
	}
	outcome, err := evaluatePeerKeyWithProof(d, req, existing, observed)
	if err != nil {
		return keyTransparencyRefusal(d, err)
	}
	if !outcome.Allowed {
		if req.RequireTransparency {
			return errs.CodeResponse(errs.ErrCodePeerKeyChanged, outcome.Reason)
		}
		d.Logger.Printf("peer key chain evaluate: no chain explains the key change: %s", outcome.Reason)
		return proto.BaseResponse{Success: true, Data: proto.PeerKeyChainEvaluateResponseData{
			State:             string(keychain.PeerKeyPinStateChanged),
			Fingerprint:       observed,
			Advanced:          false,
			PinnedFingerprint: outcome.PinnedFingerprint,
		}}
	}

	// Before the pin is written: a refusal records nothing.
	encryptionKeyFingerprint := ""
	if withEncryptionKey {
		if encryptionKeyFingerprint, err = recipient.encryptionKeyFingerprint(); err != nil {
			return commitmentFailure(d, err, errs.CodeResponse(errs.ErrCodeInternal, "failed to render the encryption key"))
		}
		if resp, ok := settlePeerEncryptionKey(d, req.OwnerAccountID, recipient, encryptionKeyFingerprint,
			&outcome.Pin, req.EncryptionKeyEvidence); !ok {
			return resp
		}
	}

	// "Moved" means the record now points at a different key than it did:
	// a pin created where there was none, or one a valid chain carried
	// forward. Re-observing the pinned key only touches last_seen_at.
	advanced := existing == nil || existing.Fingerprint != outcome.Pin.Fingerprint

	if err := keychain.SavePeerKeyPin(d.Store, req.OwnerAccountID, req.AccountID, outcome.Pin); err != nil {
		d.Logger.Printf("peer key chain evaluate error: failed to save pin: %v", err)
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "failed to save peer key pin: "+err.Error())
	}

	d.Logger.Printf("peer key chain evaluate successful (state=%s, advanced=%t)", outcome.State, advanced)
	return proto.BaseResponse{Success: true, Data: proto.PeerKeyChainEvaluateResponseData{
		State:                    string(outcome.State),
		Fingerprint:              observed,
		EncryptionKeyFingerprint: encryptionKeyFingerprint,
		Advanced:                 advanced,
		TransparencyVerified:     req.RequireTransparency && enrollmentRooted(d, &outcome.Pin, req.OwnerAccountID, req.AccountID),
	}}
}

// evaluateOwnEncryptionKey answers for this Keeper's own account. The signing
// key was compared with the keychain's, which settles it better than a pin or
// a log proof could, so neither is asked for and no pin is written. state is
// the self pin's when there is one for this key, else tofu.
func evaluateOwnEncryptionKey(d Deps, own accountRecipient, existing *keychain.PeerKeyPin, observed string) proto.BaseResponse {
	fingerprint, err := own.encryptionKeyFingerprint()
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeInternal, "failed to render the encryption key")
	}
	state := keychain.PeerKeyPinStateTOFU
	if existing != nil && existing.Fingerprint == observed {
		state = existing.State
	}
	d.Logger.Println("peer key chain evaluate successful (own account)")
	return proto.BaseResponse{Success: true, Data: proto.PeerKeyChainEvaluateResponseData{
		State: string(state), Fingerprint: observed, EncryptionKeyFingerprint: fingerprint,
	}}
}

// Evaluation wraps nothing. The wrap handler applies the device's manual
// verification policy again before producing a wrapped key.
func evaluatePeerKeyWithProof(d Deps, req proto.PeerKeyChainEvaluateRequest, existing *keychain.PeerKeyPin, observed string) (peerKeyTrustOutcome, error) {
	if req.RequireTransparency {
		rooted := enrollmentRooted(d, existing, req.OwnerAccountID, req.AccountID)
		if len(req.RotationStatements) > 0 && (!rooted || req.EnrollmentEvidence != nil) {
			return evaluatePeerFromEnrollment(d, req, existing, observed)
		}
		if existing != nil && !rooted {
			// Preserve the pin as a constraint. A leaf binding alone cannot
			// establish the account key that signed that same binding.
			unproven := *existing
			unproven.KeyTransparency = nil
			existing = &unproven
		}
		if rooted && existing.Fingerprint != observed {
			for len(req.RotationStatements) > 0 && req.RotationStatements[0].OldFingerprint != existing.Fingerprint {
				req.RotationStatements = req.RotationStatements[1:]
			}
		}
	}
	if existing != nil && existing.Fingerprint != observed {
		if err := verifyRotationTransparency(d, req.RotationStatements); err != nil {
			return peerKeyTrustOutcome{}, err
		}
	}
	outcome := evaluatePeerKeyTrust(existing, req.AccountID, observed, req.RotationStatements, d.Now().Unix())
	if !outcome.Allowed {
		return outcome, nil
	}
	err := requirePeerKeyProof(d, req.OwnerAccountID, req.AccountID, existing, &outcome.Pin, req.PublicKey, req.EnrollmentEvidence)
	return outcome, err
}
