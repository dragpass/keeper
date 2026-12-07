// chat_state.go — the conversation-state actions of DragPass chat and the
// permit gate the MLS actions share with them.
//
// Storage and its guarantees live in internal/keystore/chatstate; this file is
// the protocol edge.
//
// The order every permit-gated action runs, before the state directory is
// touched at all:
//
//	size cap → strict decode (no unknown / duplicate / missing field)
//	  → structural validation
//	  → the request and the permit name the same conversation
//	  → the permit window holds (issued_at <= now+5, now < expires_at,
//	    expires_at - issued_at == 300)
//	  → the server signature verifies under the named key version (unknown
//	    version fails closed, no active-key fallback)
//	  → only now is a store opened
//
// The last line is the point and is tested as such: a caller without a permit
// does not merely get an error, it leaves no trace in the state directory,
// because nothing opened it.
//
// The owner account is taken from the permit, never from the request. The state
// directory is partitioned by owner, so letting a caller name its own owner
// would let it pick which account's chain it advances.

package handlers

import (
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/dragpass/keeper/internal/keystore/chatstate"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/mls"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// chatStatePermitClockSkewSeconds — how far into the future a permit's
// issued_at may sit. Ordinary server/client drift and nothing more.
const chatStatePermitClockSkewSeconds = 5

// HandleChatStateReadOutbox returns the bytes a retransmission must send.
func HandleChatStateReadOutbox(d Deps, payload json.RawMessage) proto.BaseResponse {
	var req proto.ChatStateReadOutboxRequest
	store, watermark, resp, ok := openChatState(d, payload, &req)
	if !ok {
		return resp
	}
	defer store.Close()

	entry, err := store.ReadOutbox(req.ConversationID, watermark, req.ClientMessageID)
	if err != nil {
		return chatStateFailure(d, "read outbox", err)
	}
	return proto.BaseResponse{Success: true, Data: proto.ChatStateReadOutboxResponseData{
		Epoch:         entry.Position.Epoch,
		ChainIndex:    entry.Position.Generation,
		IVB64:         base64.StdEncoding.EncodeToString(entry.IV),
		CiphertextB64: base64.StdEncoding.EncodeToString(entry.Ciphertext),
		LeafIndex:     entry.Position.SenderLeafIndex,
		ContentType:   string(entry.Position.ContentType),
	}}
}

// HandleChatStatePurge erases one account's chat state. The only
// conversation-state action with no permit; see actions_chat_state.go for why a deletion this local
// is not worth a server round trip.
func HandleChatStatePurge(d Deps, payload json.RawMessage) proto.BaseResponse {
	var req proto.ChatStatePurgeRequest
	if resp, ok := decodeChatStateRequest(payload, &req); !ok {
		return resp
	}
	var removed int
	purged := false
	err := keychain.WithKeychainProcessLock(d.Store, func() error {
		if expected := req.ExpectedGenerationValue(); expected != "" {
			state, err := keychain.ReadChatLogin(d.Store)
			if err != nil {
				return err
			}
			if state.Committing {
				return keychain.ErrChatLoginStale
			}
			current, err := keychain.GetChatStateGeneration(d.Store, req.OwnerAccountID)
			if err != nil {
				return err
			}
			if current != expected {
				return nil
			}
		}
		var err error
		removed, err = chatstate.Purge(d.Store, req.OwnerAccountID)
		purged = err == nil
		return err
	})
	if err != nil {
		resp := chatStateFailure(d, "purge", err)
		if errors.Is(err, chatstate.ErrPurgeIncomplete) {
			// The erase steps ran and one failed: the state is no longer
			// intact. Say so, so the runtime on it is revoked (fail closed),
			// while the purge itself still reports failure and stays retryable.
			resp.Data = proto.ChatStatePurgeResponseData{
				RemovedConversations: removed, EraseIncomplete: true,
			}
		}
		return resp
	}
	d.Logger.Printf("chat state purge finished: purged=%t conversations=%d", purged, removed)
	return proto.BaseResponse{Success: true, Data: proto.ChatStatePurgeResponseData{
		RemovedConversations: removed, Purged: purged,
	}}
}

// ────────────────────────────────────────────────────────────────────────
// Authorization and decoding.
// ────────────────────────────────────────────────────────────────────────

// openChatState runs the whole gate and opens the owner's store. It returns a
// store only when every check passed, so no caller can reach the filesystem by
// forgetting one.
func openChatState(
	d Deps, payload json.RawMessage, req proto.ChatStateBound,
) (*chatstate.Store, chatstate.ServerWatermark, proto.BaseResponse, bool) {
	if resp, ok := authorizeChatState(d, payload, req); !ok {
		return nil, chatstate.ServerWatermark{}, resp, false
	}
	permit, _, _ := req.ChatStateContext()
	return openChatStateStore(d, permit)
}

// openChatStateStore is openChatState after the gate: it opens the permit
// owner's store and carries the permit's watermark to it. Whether that
// watermark describes this device's chain at all is the store's to judge
// (chatstate.Record.ownsChain), because only the record knows this device's
// leaf and the epoch it entered at. Only a caller that has already run
// authorizeChatState may reach it.
func openChatStateStore(
	d Deps, permit proto.ChatStatePermit,
) (*chatstate.Store, chatstate.ServerWatermark, proto.BaseResponse, bool) {
	store, err := chatstate.Open(d.Store, permit.AccountID)
	if err != nil {
		return nil, chatstate.ServerWatermark{}, chatStateFailure(d, "open", err), false
	}
	watermark := chatstate.ServerWatermark{
		Epoch:                permit.WatermarkEpoch,
		LeafIndex:            permit.WatermarkLeafIndex,
		NextHandshakeIndex:   permit.WatermarkNextHandshake,
		NextApplicationIndex: permit.WatermarkNextApplication,
		PendingRemovals:      permit.PendingRemovalAccountIDs,

		PendingLeafReplacements:  leafReplacementsOf(permit.PendingLeafReplacements),
		PendingDeviceRevocations: deviceRefsOf(permit.PendingDeviceRevocations),
	}
	return store, watermark, proto.BaseResponse{}, true
}

func deviceRefsOf(refs []proto.MLSDeviceRef) []chatstate.DeviceRef {
	if len(refs) == 0 {
		return nil
	}
	out := make([]chatstate.DeviceRef, len(refs))
	for i, r := range refs {
		out[i] = chatstate.DeviceRef{AccountID: r.AccountID, DeviceID: r.DeviceID}
	}
	return out
}

func leafReplacementsOf(entries []proto.ChatStateLeafReplacement) []chatstate.LeafReplacement {
	if len(entries) == 0 {
		return nil
	}
	out := make([]chatstate.LeafReplacement, len(entries))
	for i, e := range entries {
		out[i] = chatstate.LeafReplacement{AccountID: e.AccountID, NewFingerprint: e.NewSignatureKeyFP}
	}
	return out
}

// authorizeChatState is the permit gate without the store: decode, binding,
// window, signature. openChatState runs it first; an action that is gated by
// the same permit but reads no conversation state runs only this.
func authorizeChatState(d Deps, payload json.RawMessage, req proto.ChatStateBound) (proto.BaseResponse, bool) {
	return authorizeChatStateCapped(d, payload, req, proto.ChatStateMaxRequestBytes)
}

// authorizeChatStateCapped is authorizeChatState with the request's own size
// cap. The MLS actions carry KeyPackages, Commits, Welcomes and batches that
// one ciphertext's 32 KiB does not fit; everything after the cap is the same
// gate in the same order.
func authorizeChatStateCapped(
	d Deps, payload json.RawMessage, req proto.ChatStateBound, maxBytes int,
) (proto.BaseResponse, bool) {
	if resp, ok := decodeChatStateRequestCapped(payload, req, maxBytes); !ok {
		return resp, false
	}
	permit, orgID, conversationID := req.ChatStateContext()
	if permit.OrgID != orgID || permit.ConversationID != conversationID {
		return chatStateNotAuthorized(d, "binding"), false
	}
	if !chatStatePermitWindowHolds(permit, d.Now().Unix()) {
		return chatStateNotAuthorized(d, "permit window"), false
	}
	if err := d.ServerKeyVerifier.Verify(
		proto.ChatStatePermitCanonical(permit), permit.Signature, permit.ServerKeyVersion,
	); err != nil {
		// The verifier's message names the failing step and sometimes the key
		// version; neither belongs in a reply to a caller that just failed to
		// prove authorization.
		return chatStateNotAuthorized(d, "signature"), false
	}
	return proto.BaseResponse{}, true
}

// decodeChatStateRequest applies the size cap, the strict decode, and the
// request's own Validate. These requests are bound into a server signature, so
// they decode through strictDecodeJSON rather than the dispatcher's shared
// json.Unmarshal: a duplicate `conversation_id` would otherwise verify against
// one value and advance the chain of another.
func decodeChatStateRequest(payload json.RawMessage, req proto.Validator) (proto.BaseResponse, bool) {
	return decodeChatStateRequestCapped(payload, req, proto.ChatStateMaxRequestBytes)
}

func decodeChatStateRequestCapped(payload json.RawMessage, req proto.Validator, maxBytes int) (proto.BaseResponse, bool) {
	if len(payload) > maxBytes {
		return chatStateInvalidInput("request exceeds the maximum size"), false
	}
	if err := strictDecodeJSON(payload, req); err != nil {
		return chatStateInvalidInput("invalid chat state request: " + err.Error()), false
	}
	if err := req.Validate(); err != nil {
		return chatStateInvalidInput(err.Error()), false
	}
	return proto.BaseResponse{}, true
}

// chatStatePermitWindowHolds checks the three timing rules the server promises
// to sign into every permit. The fixed span is checked, not assumed.
func chatStatePermitWindowHolds(p proto.ChatStatePermit, nowUnix int64) bool {
	if p.IssuedAt > nowUnix+chatStatePermitClockSkewSeconds {
		return false
	}
	if nowUnix >= p.ExpiresAt {
		return false
	}
	return p.ExpiresAt-p.IssuedAt == proto.ChatStatePermitTTLSeconds
}

// ────────────────────────────────────────────────────────────────────────
// Failure responses. Fixed strings: no store paths, no request payload, and no
// hint about which authorization check refused.
// ────────────────────────────────────────────────────────────────────────

func chatStateInvalidInput(message string) proto.BaseResponse {
	return errs.CodeResponse(errs.ErrCodeChatStateInvalidInput, message)
}

func chatStateNotAuthorized(d Deps, stage string) proto.BaseResponse {
	d.Logger.Printf("chat state not authorized (%s check)", stage)
	return errs.CodeResponse(
		errs.ErrCodeChatStateNotAuthorized,
		"chat state permit is not authorized",
	)
}

func chatStateFailure(d Deps, stage string, err error) proto.BaseResponse {
	code, message := errs.ErrCodeChatStateStorageFailure, "chat state could not be read or written"
	var unverified *MLSPeerUnverifiedError
	var blocked *chatstate.SyncBlockedError
	switch {
	case errors.As(err, &blocked) && blocked.Block.Cause == chatstate.SyncBlockUnauthorizedCommit:
		return rowRefusedResponse(d, stage, blocked.Block)
	case errors.Is(err, chatstate.ErrSyncBlocked):
		code, message = errs.ErrCodeChatMLSSyncBlocked,
			"the conversation is stopped at a commit this device refused; nothing new may be sent"
	case errors.As(err, &unverified):
		return peerUnverifiedResponse(d, stage, unverified)
	case errors.Is(err, mls.ErrLeafUntrusted):
		return mlsLeafUntrustedResponse(d, stage, err)
	case errors.Is(err, errAttestationRefused):
		return chatStateNotAuthorized(d, "commit attestation")
	case errors.Is(err, mls.ErrUnavailable):
		code, message = errs.ErrCodeChatMLSCapabilityRequired,
			"this Keeper was built without the MLS library"
	case errors.Is(err, chatstate.ErrCommitPending):
		code, message = errs.ErrCodeChatMLSCommitPending,
			"a commit from this device is waiting for its outcome; confirm it first"
	case errors.Is(err, chatstate.ErrEpochStale):
		code, message = errs.ErrCodeChatMLSEpochStale,
			"the request was built for another epoch than the one this device is on"
	case errors.Is(err, chatstate.ErrHandshakeApplied):
		code, message = errs.ErrCodeChatMLSEpochStale,
			"that handshake is already applied on this device"
	case errors.Is(err, chatstate.ErrHandshakeSkipped):
		code, message = errs.ErrCodeChatMLSEpochStale,
			"an earlier handshake has not been applied on this device"
	case errors.Is(err, chatstate.ErrNoGroupState):
		code, message = errs.ErrCodeChatMLSFailed,
			"this device holds no group for this conversation"
	case errors.Is(err, chatstate.ErrGroupExists):
		code, message = errs.ErrCodeChatStateConflict,
			"this device already holds a group for this conversation"
	case errors.Is(err, chatstate.ErrNoPendingCommit):
		code, message = errs.ErrCodeChatStateConflict,
			"this device has no pending commit to settle"
	case errors.Is(err, chatstate.ErrCommitMismatch):
		code, message = errs.ErrCodeChatStateConflict,
			"the pending commit on this device has another client_commit_id"
	case errors.Is(err, mls.ErrNoKeyPackageForWelcome):
		code, message = errs.ErrCodeChatMLSWelcomeUnusable,
			"this device holds no key package the welcome is addressed to; it has to be invited again"
	case errors.Is(err, mls.ErrDuplicateAccountLeaves):
		code, message = errs.ErrCodeChatMLSFailed,
			"the welcome's tree holds more than one leaf of one account; nothing was joined"
	case errors.Is(err, mls.ErrCreatorNotOwner):
		code, message = errs.ErrCodeChatMLSFailed,
			"the new room's roles do not name its creator as owner; nothing was joined"
	case errors.Is(err, mls.ErrGroupMismatch):
		code, message = errs.ErrCodeChatMLSFailed,
			"the welcome is for a different conversation"
	case errors.Is(err, chatstate.ErrHistoryUnavailable):
		code, message = errs.ErrCodeChatMLSFailed,
			"this device has no usable local copy of that message"
	case errors.Is(err, chatstate.ErrNotUnacceptedCreate):
		code, message = errs.ErrCodeChatStateConflict,
			"the group on this device is not an unaccepted create of this device"
	case errors.Is(err, chatstate.ErrNotRemoved):
		code, message = errs.ErrCodeChatStateConflict,
			"this device was not removed from the group it holds for this conversation"
	case errors.Is(err, chatstate.ErrSeqBound):
		code, message = errs.ErrCodeChatStateConflict,
			"that seq or that message is already bound to another one"
	case errors.Is(err, chatstate.ErrRoomNameUnopenable):
		code, message = errs.ErrCodeChatMLSFailed,
			"the room name does not open under this epoch's key"
	case errors.Is(err, chatstate.ErrNotHandshake),
		errors.Is(err, chatstate.ErrOwnMessage),
		errors.Is(err, chatstate.ErrNotApplication),
		errors.Is(err, chatstate.ErrDeclarationMismatch),
		errors.Is(err, chatstate.ErrGenerationUnknown),
		errors.Is(err, chatstate.ErrBurnForward),
		errors.Is(err, mls.ErrFailed):
		code, message = errs.ErrCodeChatMLSFailed, "the mls operation failed; nothing was applied"
	case errors.Is(err, chatstate.ErrRotationPending):
		code, message = errs.ErrCodeChatMLSRotationPending,
			"a member removal is not yet applied on this device; new messages cannot be encrypted"
	case errors.Is(err, chatstate.ErrDeviceRevocationPending):
		code, message = errs.ErrCodeChatMLSRotationPending,
			"a revoked device's leaf is not yet removed on this device; new messages cannot be encrypted"
	case errors.Is(err, chatstate.ErrStatementUnverified):
		code, message = errs.ErrCodeChatMLSStatementUnverified,
			"a signed statement does not verify; nothing was built"
	case errors.Is(err, mls.ErrRolesUnsupported):
		code, message = errs.ErrCodeChatMLSRolesUnsupported,
			"a member's keeper does not support room roles; nothing was built"
	case errors.Is(err, chatstate.ErrLeafReplacementPending):
		code, message = errs.ErrCodeChatMLSLeafReplacementPending,
			"a device takeover is not yet applied on this device; new messages cannot be encrypted"
	case errors.Is(err, chatstate.ErrReplacementNotListed):
		code, message = errs.ErrCodeChatStateInvalidInput,
			"the replace names a replacement this permit does not list"
	case errors.Is(err, chatstate.ErrRekeyRequired):
		var latched *chatstate.RekeyLatchedError
		if errors.As(err, &latched) {
			return rekeyLatchedResponse(d, stage, latched.Detail)
		}
		code, message = errs.ErrCodeChatStateRekeyRequired,
			"chat state is behind its anchor; the conversation needs a new epoch"
	case errors.Is(err, chatstate.ErrHandoverInvalid):
		code, message = errs.ErrCodeChatMLSHandoverInvalid,
			"the leaf handover is not the removed leaf's signed approval of this key package's leaf; nothing was built"
	case errors.Is(err, chatstate.ErrGroupWithoutRoles):
		code, message = errs.ErrCodeChatMLSRoomRecreateRequired,
			"the group carries no roles and takes no commit; the room must be recreated; nothing was built"
	case errors.Is(err, chatstate.ErrAdmissionTimeAhead):
		code, message = errs.ErrCodeChatMLSAdmissionTimeAhead,
			"the commit's admission time is ahead of this keeper's clock; nothing was applied; retry on a later sync"
	case errors.Is(err, chatstate.ErrCommitUnauthorized):
		code, message = errs.ErrCodeChatMLSCommitUnauthorized,
			"the commit carries an add or a remove this device is not authorized to make; nothing was built"
	case errors.Is(err, chatstate.ErrLockTimeout):
		code, message = errs.ErrCodeChatStateLockTimeout,
			"another process is holding this conversation"
	case errors.Is(err, chatstate.ErrConflict):
		code, message = errs.ErrCodeChatStateConflict, "chat state changed under the lock"
	case errors.Is(err, chatstate.ErrPositionTaken):
		code, message = errs.ErrCodeChatStateConflict,
			"that chain position already carries a message"
	case errors.Is(err, chatstate.ErrNotFound):
		code, message = errs.ErrCodeChatStateNotFound, "no stored message for that client message id"
	}
	d.Logger.Printf("chat state %s failed: %s", stage, code)
	return errs.CodeResponse(code, message)
}

// rekeyLatchedResponse is CHAT_STATE_REKEY_REQUIRED from the operation that
// set an unauthorized_commit or fork latch, carrying what it was about, so the
// app can say why without a second call. Later operations answer the bare
// code, and mls_conversation_status carries the same detail.
func rekeyLatchedResponse(d Deps, stage string, detail chatstate.RekeyDetail) proto.BaseResponse {
	d.Logger.Printf("chat state %s failed: %s (%s)", stage, errs.ErrCodeChatStateRekeyRequired, detail.Cause)
	resp := errs.CodeResponse(errs.ErrCodeChatStateRekeyRequired,
		"this device refused what the server served for the conversation and latched it read-only; nothing was applied")
	resp.Data = proto.ChatStateRekeyLatchedData{
		RekeyCause:              string(detail.Cause),
		RekeyEpoch:              detail.Epoch,
		RekeyCommitterAccountID: detail.CommitterAccountID,
		RekeyCommitterDeviceID:  detail.CommitterDeviceID,
	}
	return resp
}

// rowRefusedResponse is CHAT_MLS_ROW_REFUSED with the block it recorded.
func rowRefusedResponse(d Deps, stage string, b chatstate.SyncBlock) proto.BaseResponse {
	d.Logger.Printf("chat state %s failed: %s (%s)", stage, errs.ErrCodeChatMLSRowRefused, b.Cause)
	resp := errs.CodeResponse(errs.ErrCodeChatMLSRowRefused,
		"this device refused a commit the server served and stopped at its epoch; nothing was applied")
	resp.Data = syncBlockWire(&b)
	return resp
}

func syncBlockWire(b *chatstate.SyncBlock) *proto.MLSSyncBlock {
	if b == nil {
		return nil
	}
	return &proto.MLSSyncBlock{
		Epoch: b.Epoch, Cause: b.Cause, CommitterAccountID: b.CommitterAccountID,
		CommitterDeviceID: b.CommitterDeviceID, CommitSHA256: b.CommitHash,
	}
}

// mlsLeafUntrustedResponse is CHAT_MLS_LEAF_UNTRUSTED. When the refusal was a
// changed account key it carries both fingerprints, as peer_key_changed does,
// so the UI can offer §5.5's three paths without asking the server for the
// very key the refusal is about. The reason names a condition, never a value.
func mlsLeafUntrustedResponse(d Deps, stage string, err error) proto.BaseResponse {
	d.Logger.Printf("chat state %s failed: %s", stage, errs.ErrCodeChatMLSLeafUntrusted)
	resp := errs.CodeResponse(
		errs.ErrCodeChatMLSLeafUntrusted,
		"a leaf entering the group is not vouched for by its account; nothing was applied",
	)
	var detail *MLSLeafUntrustedError
	if errors.As(err, &detail) && detail.KeyTransparencyCode != "" {
		code := errs.ErrCodeChatMLSKeyTransparencyUnverified
		switch detail.KeyTransparencyCode {
		case errs.ErrCodeKeyTransparencyFork:
			code = errs.ErrCodeChatMLSKeyTransparencyFork
		case errs.ErrCodeKeyTransparencyTrustInvalid:
			code = errs.ErrCodeChatMLSKeyTransparencyTrustInvalid
		}
		return errs.CodeResponse(code, keyTransparencyRefusalMessage(detail.KeyTransparencyCode))
	}
	if errors.As(err, &detail) && detail.ObservedFingerprint != "" {
		resp.Data = proto.PeerKeyChangedResponseData{
			ObservedFingerprint: detail.ObservedFingerprint,
			PinnedFingerprint:   detail.PinnedFingerprint,
		}
	}
	return resp
}
