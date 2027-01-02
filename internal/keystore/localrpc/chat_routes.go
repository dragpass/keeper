package localrpc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dragpass/keeper/internal/keystore"
	"github.com/dragpass/keeper/internal/keystore/dispatch"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/secure"
)

// errSessionGone means the session was closed between opening the request
// and acting on it; the App sees the same 401 it gets for an unknown session.
var errSessionGone = errors.New("local session is gone")

// longWriteRoute names the routes whose answer can take far longer than the
// default write deadline: a room create verifying 32 KeyPackages and their
// transparency evidence, a 200-message display batch, a chat call queued
// behind an Extension request on the request lock, and the big wrap
// fan-outs. The Extension's Native Messaging wrappers allow 30 s for them.
func longWriteRoute(path string) bool {
	if _, ok := appRoutes[path]; !ok {
		return false
	}
	switch path {
	case "/v1/peer-key/chain-evaluate", "/v1/archive/archive_key_split", "/v1/archive/archive_quorum_combine_and_rewrap", "/v1/archive/archive_quorum_combine_to_staged":
		return true
	}
	if path == "/v1/key-transparency/monitor" {
		return true
	}
	return strings.HasPrefix(path, "/v1/chat/")
}

// chatActionRoute exposes one chat action at /v1/chat/<action> with the
// action's own request type and the cap its handler enforces, so the route
// never refuses what the handler would take nor lets through more.
func chatActionRoute(action string, input func() any, limit int) (string, appRoute) {
	return "/v1/chat/" + action, appRoute{action: action, input: input, plainLimit: limit}
}

const (
	mlsCap     = proto.MLSChatMaxRequestBytes
	stateCap   = proto.ChatStateMaxRequestBytes
	displayCap = proto.MLSDecryptMaxRequestBytes
)

// chatActionSpec is one chat action's route: its request type and the cap
// its handler enforces.
type chatActionSpec struct {
	action string
	input  func() any
	limit  int
}

var chatActionSpecs = []chatActionSpec{
	{proto.MLSGroupCreate, func() any { return &proto.MLSGroupCreateRequest{} }, mlsCap},
	{proto.MLSGroupDiscardUnaccepted, func() any { return &proto.MLSGroupDiscardUnacceptedRequest{} }, stateCap},
	{proto.MLSCommitDiscardRefused, func() any { return &proto.MLSCommitDiscardRefusedRequest{} }, stateCap},
	{proto.MLSConversationForgetRemoved, func() any { return &proto.MLSConversationForgetRemovedRequest{} }, stateCap},
	{proto.MLSCommitBuild, func() any { return &proto.MLSCommitBuildRequest{} }, mlsCap},
	{proto.MLSCommitConfirm, func() any { return &proto.MLSCommitConfirmRequest{} }, mlsCap},
	{proto.MLSProcess, func() any { return &proto.MLSProcessRequest{} }, mlsCap},
	{proto.MLSJoin, func() any { return &proto.MLSJoinRequest{} }, mlsCap},
	{proto.MLSEncrypt, func() any { return &proto.MLSEncryptRequest{} }, stateCap},
	{proto.MLSMarkSent, func() any { return &proto.MLSMarkSentRequest{} }, stateCap},
	{proto.MLSDecryptBatchForAppDisplay, func() any { return &proto.MLSDecryptBatchForAppDisplayRequest{} }, displayCap},
	{proto.MLSRoomNameSeal, func() any { return &proto.MLSRoomNameSealRequest{} }, stateCap},
	{proto.MLSRoomNameOpen, func() any { return &proto.MLSRoomNameOpenRequest{} }, stateCap},
	{proto.MLSConversationStatus, func() any { return &proto.MLSConversationStatusRequest{} }, stateCap},
	{proto.MLSEpochComparison, func() any { return &proto.MLSEpochComparisonRequest{} }, stateCap},
	{proto.MLSRejoinRequestSign, func() any { return &proto.MLSRejoinRequestSignRequest{} }, stateCap},
	{proto.MLSLeaveRequestSign, func() any { return &proto.MLSLeaveRequestSignRequest{} }, stateCap},
	{proto.ChatStateReadOutbox, func() any { return &proto.ChatStateReadOutboxRequest{} }, stateCap},
	{proto.ChatStatePurge, func() any { return &proto.ChatStatePurgeRequest{} }, stateCap},
	{proto.ChatStatePurgeUnversioned, func() any { return &proto.ChatStatePurgeUnversionedRequest{} }, stateCap},
	// The leaf, KeyPackage and statement actions decode leniently and have
	// no cap of their own; their fixed-field requests fit the chat state
	// cap with room to spare.
	{proto.ActionMLSLeafStatus, func() any { return &proto.MLSLeafStatusRequest{} }, stateCap},
	{proto.ActionMLSLeafDeclare, func() any { return &proto.MLSLeafDeclareRequest{} }, stateCap},
	{proto.ActionMLSLeafPromote, func() any { return &proto.MLSLeafPromoteRequest{} }, stateCap},
	{proto.ActionMLSLeafAbort, func() any { return &proto.MLSLeafAbortRequest{} }, stateCap},
	{proto.ActionMLSLeafHandoverSign, func() any { return &proto.MLSLeafHandoverSignRequest{} }, stateCap},
	{proto.MLSKeyPackageGenerate, func() any { return &proto.MLSKeyPackageGenerateRequest{} }, stateCap},
	{proto.OrgMemberRemovalSign, func() any { return &proto.OrgMemberRemovalSignRequest{} }, stateCap},
	{proto.MLSDeviceRevokeSign, func() any { return &proto.MLSDeviceRevokeSignRequest{} }, stateCap},
}

// chatRoutes is the App's chat surface. Whether an action needs the chat
// runtime lease is decided in keystore (chat_runtime.go) for every caller,
// not here.
func chatRoutes() map[string]appRoute {
	routes := map[string]appRoute{
		"/v1/chat/capability": {
			input: func() any { return &struct{}{} },
			run:   runChatCapability,
		},
		"/v1/chat/runtime/claim": {
			input: func() any { return &chatRuntimeClaimInput{} },
			run:   runChatRuntimeClaim,
		},
		"/v1/chat/runtime/release": {
			input: func() any { return &chatRuntimeReleaseInput{} },
			run:   runChatRuntimeRelease,
		},
		"/v1/chat/room_row_name_seal": {
			input: func() any { return &roomRowNameSeal{} },
			run:   runRoomRowNameSeal,
		},
		// The online decision path (lv78): every protected MLS action runs
		// only through prepare, the App's API request, then execute. Each
		// carries the action's full request, so they take the largest cap.
		"/v1/chat/online/prepare": {
			input:      func() any { return &proto.ChatOnlinePrepareRequest{} },
			run:        runChatOnlinePrepare,
			plainLimit: chatOnlineCap,
		},
		"/v1/chat/online/execute": {
			input:      func() any { return &proto.ChatOnlineExecuteRequest{} },
			run:        runChatOnlineExecute,
			plainLimit: chatOnlineCap,
		},
		// The account-level MLS actions (lv78 A1b) take the same path with
		// the API's account decision, under their own challenges.
		"/v1/chat/account-online/prepare": {
			input:      func() any { return &proto.MLSAccountOnlinePrepareRequest{} },
			run:        runMLSAccountOnlinePrepare,
			plainLimit: chatOnlineCap,
		},
		"/v1/chat/account-online/execute": {
			input:      func() any { return &proto.MLSAccountOnlineExecuteRequest{} },
			run:        runMLSAccountOnlineExecute,
			plainLimit: chatOnlineCap,
		},
	}
	for _, r := range chatActionSpecs {
		path, route := chatActionRoute(r.action, r.input, r.limit)
		routes[path] = route
	}
	return routes
}

// chatOnlineCap is the largest protected request plus the decision.
const chatOnlineCap = max(proto.MLSChatMaxRequestBytes, proto.MLSDecryptMaxRequestBytes, proto.ChatStateMaxRequestBytes) + 8*1024

// admitsActionRequest applies the protected action's own route rules to the
// request the online routes carry for it: its cap and its strict decode.
func admitsActionRequest(action string, request []byte) bool {
	for _, spec := range chatActionSpecs {
		if spec.action == action {
			return len(request) <= spec.limit && decodeStrict(bytes.NewReader(request), spec.input()) == nil
		}
	}
	return false
}

func runChatOnlinePrepare(s *Server, request appRequest, input any) (proto.BaseResponse, error) {
	in := input.(*proto.ChatOnlinePrepareRequest)
	defer secure.Zeroize(in.Request)
	if !admitsActionRequest(in.Action, in.Request) {
		return proto.BaseResponse{}, errAppRouteRefused
	}
	return s.app.PrepareChatOnline(request.ctx, request.generation, *in), nil
}

// runChatOnlineExecute hands the action the request bytes the App sent
// inside the body, which are the bytes the commitment was made over.
func runChatOnlineExecute(s *Server, request appRequest, input any) (proto.BaseResponse, error) {
	in := input.(*proto.ChatOnlineExecuteRequest)
	defer secure.Zeroize(in.Request)
	if !admitsActionRequest(in.Action, in.Request) {
		return proto.BaseResponse{}, errAppRouteRefused
	}
	response := s.app.ExecuteChatOnline(request.ctx, request.token, request.epoch, request.generation, *in)
	if s.onAction != nil {
		s.onAction(in.Action, in.Request, response)
	}
	return response, nil
}

// admitsAccountActionRequest is admitsActionRequest for the account-level
// path: only an action that needs an account decision.
func admitsAccountActionRequest(action string, request []byte) bool {
	return dispatch.AccountOnlineDecisionRequired(action) && admitsActionRequest(action, request)
}

func runMLSAccountOnlinePrepare(s *Server, request appRequest, input any) (proto.BaseResponse, error) {
	in := input.(*proto.MLSAccountOnlinePrepareRequest)
	defer secure.Zeroize(in.Request)
	if !admitsAccountActionRequest(in.Action, in.Request) {
		return proto.BaseResponse{}, errAppRouteRefused
	}
	return s.app.PrepareMLSAccountOnline(request.ctx, request.generation, *in), nil
}

// runMLSAccountOnlineExecute hands the action the request bytes the App sent
// inside the body, which are the bytes the commitment was made over.
func runMLSAccountOnlineExecute(s *Server, request appRequest, input any) (proto.BaseResponse, error) {
	in := input.(*proto.MLSAccountOnlineExecuteRequest)
	defer secure.Zeroize(in.Request)
	if !admitsAccountActionRequest(in.Action, in.Request) {
		return proto.BaseResponse{}, errAppRouteRefused
	}
	response := s.app.ExecuteMLSAccountOnline(request.ctx, request.token, request.epoch, request.generation, *in)
	if s.onAction != nil {
		s.onAction(in.Action, in.Request, response)
	}
	return response, nil
}

// runChatCapability is ping without the binary path, which the App does not
// need and /v1/health keeps to itself as well.
func runChatCapability(s *Server, request appRequest, _ any) (proto.BaseResponse, error) {
	response, err := s.handle(request.ctx, request.token, proto.ActionPing, nil)
	if err != nil || !response.Success {
		return response, err
	}
	var data proto.PingResponseData
	if err := remarshal(response.Data, &data); err != nil {
		return proto.BaseResponse{}, err
	}
	return proto.BaseResponse{Success: true, Data: map[string]any{
		"version":           data.Version,
		"hash":              data.Hash,
		"chat_contract":     data.ChatContract,
		"chat_capabilities": data.ChatCapabilities,
	}}, nil
}

type chatRuntimeHolder struct {
	HolderID string `json:"holder_id"`
}

var holderIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{22,64}$`)

func (h *chatRuntimeHolder) valid() bool { return holderIDPattern.MatchString(h.HolderID) }

// chatRuntimeReleaseInput names the grant to end (lv74). lease_id is optional
// on the wire so an older App's release decodes; without it nothing is
// released.
type chatRuntimeReleaseInput struct {
	chatRuntimeHolder
	LeaseID string `json:"lease_id,omitempty"`
}

var leaseIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

// chatRuntimeClaimInput carries the epoch a running runtime already holds, so
// a re-claim after a revocation is refused instead of handing it a new one.
type chatRuntimeClaimInput struct {
	chatRuntimeHolder
	Epoch    string `json:"epoch,omitempty"`
	Sequence uint64 `json:"sequence,omitempty"`
}

// runChatRuntimeClaim binds the lease to the calling session. s.mu is not
// held across ClaimChatRuntimeBound, which takes App.requestMu and reads the
// keyring (lv175 W4: a claim parked there held every other request in
// refreshSecret). Instead the session is read before the claim and checked
// again after it; a session closed, expired or dropped by a secret rotation
// in between gets the lease it was just granted dropped, so a deleted session
// cannot leave a lease behind it.
func runChatRuntimeClaim(s *Server, request appRequest, input any) (proto.BaseResponse, error) {
	holder := input.(*chatRuntimeClaimInput)
	if !holder.valid() || (holder.Epoch != "" && !chatRuntimeEpochPattern.MatchString(holder.Epoch)) {
		return proto.BaseResponse{}, errAppRouteRefused
	}
	expires, now, ok := s.liveSessionExpiry(request.token)
	if !ok {
		return proto.BaseResponse{}, errSessionGone
	}
	claim, bindingFailure := s.app.ClaimChatRuntimeBound(request.ctx, holder.HolderID, request.token, expires.Sub(now), holder.Epoch, request.generation, holder.Sequence)
	if !s.sessionUnchangedOrDropLease(request.token, expires) {
		return proto.BaseResponse{}, errSessionGone
	}
	if bindingFailure != "" {
		return proto.BaseResponse{Error: "chat session admission refused", ErrorCode: bindingFailure}, nil
	}
	if claim.Revoked != "" {
		return keystore.ChatRuntimeRevokedResponse(claim.Revoked), nil
	}
	if !claim.Granted {
		return proto.BaseResponse{
			Error:     "the chat runtime is held elsewhere on this device",
			ErrorCode: keystore.ErrCodeChatRuntimeBusy,
			Data:      map[string]string{"holder": claim.BusyHolder},
		}, nil
	}
	return proto.BaseResponse{Success: true, Data: map[string]any{
		"expires_at":  claim.ExpiresAt.Unix(),
		"ttl_seconds": int64(claim.ExpiresAt.Sub(s.app.Clock()).Seconds()),
		"epoch":       claim.Epoch,
		"lease_id":    claim.LeaseID,
	}}, nil
}

// runChatRuntimeRelease ends the lease only for the session that holds it and
// the grant it names, so a release processed late cannot end a newer lease.
func runChatRuntimeRelease(s *Server, request appRequest, input any) (proto.BaseResponse, error) {
	release := input.(*chatRuntimeReleaseInput)
	if !release.valid() || (release.LeaseID != "" && !leaseIDPattern.MatchString(release.LeaseID)) {
		return proto.BaseResponse{}, errAppRouteRefused
	}
	return proto.BaseResponse{Success: true, Data: map[string]bool{
		"released": s.app.ReleaseChatRuntime(release.HolderID, request.token, release.LeaseID),
	}}, nil
}

// roomRowNameSeal is the name a room row is created with on the server. The
// real name travels MLS-sealed; this copy is sealed under a Group DEK that is
// generated, used once and dropped, the way the Extension does it
// (chat-runtime.ts sealRoomNameOnce). There is no handle and no AAD input, so
// the route cannot be turned into a general encrypt.
type roomRowNameSeal struct {
	OrgID          string `json:"org_id"`
	ConversationID string `json:"conversation_id"`
	PlaintextB64   string `json:"plaintext_b64"`
}

const (
	roomRowNameSealDEKVersion = "1"
	roomNameMaxBytes          = 256
	nilUUID                   = "00000000-0000-0000-0000-000000000000"
)

func runRoomRowNameSeal(s *Server, request appRequest, input any) (proto.BaseResponse, error) {
	in := input.(*roomRowNameSeal)
	for _, id := range []string{in.OrgID, in.ConversationID} {
		if !validUUID(id) || id == nilUUID {
			return proto.BaseResponse{}, errAppRouteRefused
		}
	}
	name, err := base64.StdEncoding.DecodeString(in.PlaintextB64)
	if err != nil || len(name) == 0 || len(name) > roomNameMaxBytes || !utf8.Valid(name) {
		secure.Zeroize(name)
		return proto.BaseResponse{}, errAppRouteRefused
	}
	secure.Zeroize(name)

	// Generate, seal and close run as one unit, so no device sign-out closes
	// the throwaway handle between them.
	return s.handleFencedSteps(request, "", func(step stepFunc) (proto.BaseResponse, error) {
		own, err := readOwnPublicKey(step)
		if err != nil {
			return proto.BaseResponse{}, err
		}
		generate, _ := json.Marshal(proto.GroupDEKGenerateAndOpenRequest{MyPublicKey: own})
		generated, err := step(proto.ActionGroupDEKGenerateAndOpen, generate)
		if err != nil || !generated.Success {
			return generated, err
		}
		var opened proto.GroupDEKGenerateAndOpenResponseData
		if err := remarshal(generated.Data, &opened); err != nil || opened.GroupHandle == "" {
			return proto.BaseResponse{}, errAppRouteRefused
		}
		defer func() {
			closeRequest, _ := json.Marshal(proto.GroupSessionCloseRequest{GroupHandle: opened.GroupHandle})
			_, _ = step(proto.ActionGroupSessionClose, closeRequest)
		}()

		encrypt, _ := json.Marshal(proto.GroupEncryptWithAADRequest{
			GroupHandle:  opened.GroupHandle,
			PlaintextB64: in.PlaintextB64,
			AADB64:       base64.StdEncoding.EncodeToString([]byte(roomNameAAD(in.OrgID, in.ConversationID, roomRowNameSealDEKVersion))),
		})
		sealed, err := step(proto.ActionGroupEncryptWithAAD, encrypt)
		if err != nil || !sealed.Success {
			return sealed, err
		}
		var data proto.GroupEncryptResponseData
		if err := remarshal(sealed.Data, &data); err != nil || data.IVB64 == "" || data.CiphertextB64 == "" {
			return proto.BaseResponse{}, errAppRouteRefused
		}
		return proto.BaseResponse{Success: true, Data: map[string]string{
			"iv_b64":         data.IVB64,
			"ciphertext_b64": data.CiphertextB64,
		}}, nil
	})
}

// roomNameAAD is the room name canonical AAD. dragpass
// packages/crypto/lib/chat-aad.mts builds the same string; both pin the same
// golden vector (chat_routes_test.go), so a change to either breaks a test.
func roomNameAAD(orgID, conversationID, dekVersion string) string {
	return "dragpass.room|1|" + orgID + "|" + conversationID + "|" + dekVersion
}

func remarshal(from, into any) error {
	raw, err := json.Marshal(from)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}

// peerKeyRoutes is the key-trust panel. The requests are the actions' own,
// under the App-origin limit of threat model §4.12. List, verify, the safety
// number and the chain evaluation are App-only actions; the policy pair is
// also the Extension options page's.
// peer_key_pin_forget is left out: forgetting a pin re-TOFUs a changed key,
// and the key-trust UI no longer offers it (MLS hardening policy Q9 (a)).
var peerKeyRoutes = map[string]appRoute{
	"/v1/key-transparency/monitor": {
		input:      func() any { return &proto.KeyTransparencyMonitorRequest{} },
		plainLimit: proto.KeyTransparencyMonitorMaxRequestSize,
		run:        runKeyTransparencyMonitor,
	},
	"/v1/peer-key/pin-list": {
		action: proto.ActionPeerKeyPinList,
		input:  func() any { return &proto.PeerKeyPinListRequest{} },
	},
	"/v1/peer-key/pin-verify": {
		action: proto.ActionPeerKeyPinVerify,
		input:  func() any { return &proto.PeerKeyPinVerifyRequest{} },
	},
	"/v1/peer-key/safety-number": {
		action: proto.ActionPeerKeySafetyNumber,
		input:  func() any { return &proto.PeerKeySafetyNumberRequest{} },
	},
	"/v1/peer-key/chain-evaluate": {
		action:     proto.ActionPeerKeyChainEvaluate,
		input:      func() any { return &proto.PeerKeyChainEvaluateRequest{} },
		plainLimit: proto.DEKRewrapMaxRequestBytes,
	},
	"/v1/peer-key/policy-get": {
		action: proto.ActionPeerKeyPolicyGet,
		input:  func() any { return &proto.PeerKeyPolicyGetRequest{} },
	},
	"/v1/peer-key/policy-set": {
		action: proto.ActionPeerKeyPolicySet,
		input:  func() any { return &proto.PeerKeyPolicySetRequest{} },
	},
}

func runKeyTransparencyMonitor(s *Server, request appRequest, input any) (proto.BaseResponse, error) {
	monitorRequest := input.(*proto.KeyTransparencyMonitorRequest)
	if err := monitorRequest.Validate(); err != nil {
		return proto.BaseResponse{}, errAppRouteRefused
	}
	return s.app.VerifyKeyTransparencyAccountEvents(request.ctx, *monitorRequest), nil
}

// archiveRoutes is the org archive key, break-glass and quorum surface.
// Recipients that are member account keys (a break-glass re-grant, a quorum
// combine) must name their accounts, so Keeper judges each against its peer
// key pin as rewrap-for-member does, and a changed key refuses. The rest name
// keys no pin tracks, and stay the threat model §4.11 accepted gap: an
// ownership handoff and a split go to account archive keys, and a share
// rewrap to the ephemeral key of a recovery session. The one target Keeper
// knows itself, the staged key of a rotation, is bound here.
var archiveRoutes = map[string]appRoute{
	"/v1/archive/archive_key_generate":         {action: proto.ActionArchiveKeyGenerate, input: func() any { return &proto.ArchiveKeyGenerateRequest{} }},
	"/v1/archive/archive_key_status":           {action: proto.ActionArchiveKeyStatus, input: func() any { return &proto.ArchiveKeyStatusRequest{} }},
	"/v1/archive/account_archive_key_generate": archiveEmptyRoute(proto.ActionAccountArchiveKeyGenerate),
	"/v1/archive/archive_key_rotate_begin":     {action: proto.ActionArchiveKeyRotateBegin, input: func() any { return &proto.ArchiveKeyRotateBeginRequest{} }},
	"/v1/archive/archive_key_rotate_commit":    {action: proto.ActionArchiveKeyRotateCommit, input: func() any { return &proto.ArchiveKeyRotateCommitRequest{} }},
	"/v1/archive/archive_key_rotate_abort":     {action: proto.ActionArchiveKeyRotateAbort, input: func() any { return &proto.ArchiveKeyRotateAbortRequest{} }},
	"/v1/archive/archive_session_begin":        {action: proto.ActionArchiveSessionBegin, input: func() any { return &proto.ArchiveSessionBeginRequest{} }},
	"/v1/archive/archive_session_end":          {action: proto.ActionArchiveSessionEnd, input: func() any { return &proto.ArchiveSessionEndRequest{} }},
	// Only after the user confirmed discarding a pre-lv90 device-wide
	// session key; the body must carry confirm_discard: true.
	"/v1/archive/archive_session_legacy_discard": {action: proto.ActionArchiveSessionLegacyDiscard, input: func() any { return &proto.ArchiveSessionLegacyDiscardRequest{} }},
	"/v1/archive/archive_session_set_expiry":     {action: proto.ActionArchiveSessionSetExpiry, input: func() any { return &proto.ArchiveSessionSetExpiryRequest{} }},
	// Only after the user confirmed discarding the named key; the body must
	// carry confirm_discard: true.
	"/v1/archive/archive_session_discard": {action: proto.ActionArchiveSessionDiscard, input: func() any { return &proto.ArchiveSessionDiscardRequest{} }},
	"/v1/archive/archive_session_status":  {action: proto.ActionArchiveSessionStatus, input: func() any { return &proto.ArchiveSessionStatusRequest{} }},
	"/v1/archive/archive_unwrap_and_rewrap": {
		action:     proto.ActionArchiveUnwrapAndRewrap,
		input:      func() any { return &appArchiveRewrap{} },
		bind:       bindArchiveRewrap,
		plainLimit: proto.ChatStateMaxRequestBytes,
	},
	"/v1/archive/archive_key_split": {
		action:     proto.ActionArchiveKeySplit,
		input:      func() any { return &proto.ArchiveKeySplitRequest{} },
		plainLimit: proto.DEKRewrapMaxRequestBytes,
	},
	// Split custody (lv86): each request carries its own signed decision or
	// receipt, which the handler verifies; the route only forwards it.
	"/v1/archive/archive_quorum_rotation_prepare":                  {action: proto.ActionArchiveRotationPrepare, input: func() any { return &proto.ArchiveRotationPrepare{} }, plainLimit: proto.DEKRewrapMaxRequestBytes},
	"/v1/archive/archive_reconfiguration_session_key_proof":        {action: proto.ActionArchiveSessionKeyProof, input: func() any { return &proto.ArchiveReconfigurationSessionKeyProof{} }},
	"/v1/archive/archive_reconfiguration_source_key_proof":         {action: proto.ActionArchiveSourceKeyProof, input: func() any { return &proto.ArchiveReconfigurationSessionKeyProof{} }},
	"/v1/archive/archive_recovery_session_key_proof":               {action: proto.ActionArchiveRecoverySessionKeyProof, input: func() any { return &proto.ArchiveRecoverySessionKeyProof{} }},
	"/v1/archive/archive_reconfiguration_supplement_prepare":       {action: proto.ActionSupplementPrepare, input: func() any { return &proto.SupplementPrepare{} }},
	"/v1/archive/archive_reconfiguration_supplement_damage_status": {action: proto.ActionSupplementDamageStatus, input: func() any { return &proto.SupplementPrepare{} }},
	"/v1/archive/archive_reconfiguration_supplement_discard":       {action: proto.ActionSupplementDiscard, input: func() any { return &proto.SupplementDiscard{} }},
	"/v1/archive/archive_reconfiguration_supplement_promote":       {action: proto.ActionSupplementPromote, input: func() any { return &proto.SupplementPromote{} }},
	"/v1/archive/archive_quorum_combine_to_staged":                 {action: proto.ActionArchiveQuorumCombineToStaged, input: func() any { return &proto.ArchiveRotationExecute{} }, plainLimit: proto.DEKRewrapMaxRequestBytes},
	"/v1/archive/archive_split_prepare": {
		action:     proto.ActionArchiveSplitPrepare,
		input:      func() any { return &proto.ArchiveSplitPrepareRequest{} },
		plainLimit: proto.DEKRewrapMaxRequestBytes,
	},
	"/v1/archive/archive_share_proof_prepare": {
		action:     proto.ActionArchiveShareProofPrepare,
		input:      func() any { return &proto.ArchiveShareProofPrepareRequest{} },
		plainLimit: proto.DEKRewrapMaxRequestBytes,
	},
	"/v1/archive/archive_share_open_proof": {
		action:     proto.ActionArchiveShareOpenProof,
		input:      func() any { return &proto.ArchiveShareOpenProofRequest{} },
		plainLimit: proto.DEKRewrapMaxRequestBytes,
	},
	"/v1/archive/archive_split_status": {action: proto.ActionArchiveSplitStatus, input: func() any { return &proto.ArchiveSplitStatusRequest{} }},
	"/v1/archive/archive_split_finalize": {
		action: proto.ActionArchiveSplitFinalize,
		input:  func() any { return &proto.ArchiveSplitFinalizeRequest{} },
	},
	"/v1/archive/archive_split_abandon": {
		action: proto.ActionArchiveSplitAbandon,
		input:  func() any { return &proto.ArchiveSplitAbandonRequest{} },
	},
	"/v1/archive/archive_share_prepare": {
		action:     proto.ActionArchiveSharePrepare,
		input:      func() any { return &proto.ArchiveSharePrepareRequest{} },
		plainLimit: proto.DEKRewrapMaxRequestBytes,
	},
	"/v1/archive/archive_share_rewrap": {
		action:     proto.ActionArchiveShareRewrap,
		input:      func() any { return &proto.ArchiveShareRewrapRequest{} },
		plainLimit: proto.ArchiveShareRewrapMaxRequestBytes,
	},
	// Legacy quorum reconfiguration (lv90): stages the new key in the org's
	// reconfiguration slot and returns only public material.
	"/v1/archive/archive_reconfigure_stage": {
		action: proto.ActionArchiveReconfigureStage,
		input:  func() any { return &proto.ArchiveReconfigureStageRequest{} },
	},
	"/v1/archive/archive_quorum_combine_and_rewrap": {
		action:     proto.ActionArchiveQuorumCombineAndRewrap,
		input:      func() any { return &appQuorumCombine{} },
		bind:       bindQuorumCombine,
		plainLimit: proto.DEKRewrapMaxRequestBytes,
	},
}

func archiveEmptyRoute(action string) appRoute {
	return appRoute{action: action, input: func() any { return &struct{}{} }}
}

// appArchiveRewrap names its target, exactly one of: the staged archive key
// of a rotation in progress, which Keeper reads itself; a member's account key
// for a break-glass re-grant, with both account ids so the pin is enforced;
// or the new owner's account archive key for an ownership handoff.
type appArchiveRewrap struct {
	ArchiveRecipientAccountID       string                         `json:"archive_recipient_account_id,omitempty"`
	EnrollmentEvidence              *proto.KeyTransparencyEvidence `json:"enrollment_evidence,omitempty"`
	EncryptionKeyEvidence           *proto.KeyTransparencyEvidence `json:"encryption_key_evidence,omitempty"`
	Decision                        *proto.GroupRewrapDecision     `json:"decision,omitempty"`
	OrgID                           string                         `json:"org_id,omitempty"`
	WrappedForArchiveB64            string                         `json:"wrapped_for_archive_b64"`
	WrappingAlg                     string                         `json:"wrapping_alg"`
	ToStagedArchiveKey              bool                           `json:"to_staged_archive_key,omitempty"`
	RecipientPublicKey              string                         `json:"recipient_public_key,omitempty"`
	RecipientEncryptionPublicKey    string                         `json:"recipient_encryption_public_key,omitempty"`
	RecipientEncryptionKeySignature string                         `json:"recipient_encryption_key_signature,omitempty"`
	OwnerAccountID                  string                         `json:"owner_account_id,omitempty"`
	RecipientAccountID              string                         `json:"recipient_account_id,omitempty"`
	RotationStatements              []proto.KeyRotationStatement   `json:"rotation_statements,omitempty"`
	AccountArchivePublicKey         string                         `json:"account_archive_public_key,omitempty"`
	GrantContext                    *proto.GrantContext            `json:"grant_context,omitempty"`
}

func (r appArchiveRewrap) ValidateWrappingAlg() error {
	return proto.ArchiveUnwrapAndRewrapRequest{WrappingAlg: r.WrappingAlg}.ValidateWrappingAlg()
}

func bindArchiveRewrap(s *Server, ctx context.Context, input any) (any, error) {
	in := input.(*appArchiveRewrap)
	member := in.RecipientPublicKey != ""
	handoff := in.AccountArchivePublicKey != ""
	targets := 0
	for _, chosen := range []bool{in.ToStagedArchiveKey, member, handoff} {
		if chosen {
			targets++
		}
	}
	if targets != 1 ||
		(!member && (in.RecipientEncryptionPublicKey != "" || in.RecipientEncryptionKeySignature != "")) ||
		(member && (in.OwnerAccountID == "" || in.RecipientAccountID == "" || in.ArchiveRecipientAccountID != "")) ||
		(handoff && (in.OwnerAccountID == "" || in.ArchiveRecipientAccountID == "" || in.RecipientAccountID != "" || len(in.RotationStatements) > 0 || in.EnrollmentEvidence != nil || in.EncryptionKeyEvidence != nil)) ||
		(in.ToStagedArchiveKey && (in.OwnerAccountID == "" || in.RecipientAccountID != "" || in.ArchiveRecipientAccountID != "" || len(in.RotationStatements) > 0 || in.EnrollmentEvidence != nil || in.EncryptionKeyEvidence != nil)) {
		return nil, errAppRouteRefused
	}
	if member {
		return proto.ArchiveUnwrapAndRewrapRequest{
			Decision: in.Decision, EnrollmentEvidence: in.EnrollmentEvidence,
			EncryptionKeyEvidence:           in.EncryptionKeyEvidence,
			OrgID:                           in.OrgID,
			WrappedForArchiveB64:            in.WrappedForArchiveB64,
			WrappingAlg:                     in.WrappingAlg,
			RecipientPublicKey:              in.RecipientPublicKey,
			RecipientEncryptionPublicKey:    in.RecipientEncryptionPublicKey,
			RecipientEncryptionKeySignature: in.RecipientEncryptionKeySignature,
			OwnerAccountID:                  in.OwnerAccountID,
			RecipientAccountID:              in.RecipientAccountID,
			RotationStatements:              in.RotationStatements,
			GrantContext:                    in.GrantContext,
		}, nil
	}
	target := in.AccountArchivePublicKey
	if in.ToStagedArchiveKey {
		// A public key, read without the request lock: a rotate_begin that
		// lands in between restages, and this grant goes to the key the App
		// no longer holds a fingerprint for. The App's rotation already
		// fails in that case, since its begin answer named the old one.
		// The stage is the org's own, else the device-wide one commit would
		// also fall back to.
		_, staged, found, err := keychain.FindArchiveKey(s.app.Store, keychain.OrgArchiveStagingCandidates(in.OrgID))
		if err != nil || !found {
			return nil, errAppRouteRefused
		}
		target = staged
	}
	return proto.ArchiveUnwrapAndRewrapRequest{
		Decision: in.Decision, EnrollmentEvidence: in.EnrollmentEvidence,
		OrgID:                     in.OrgID,
		WrappedForArchiveB64:      in.WrappedForArchiveB64,
		WrappingAlg:               in.WrappingAlg,
		RecipientPublicKey:        target,
		ToStagedArchiveKey:        in.ToStagedArchiveKey,
		OwnerAccountID:            in.OwnerAccountID,
		ArchiveRecipientAccountID: in.ArchiveRecipientAccountID,
		GrantContext:              in.GrantContext,
	}, nil
}

// appQuorumCombine is the combine with only the pin-carrying recipient list:
// every re-grant target names its account.
type appQuorumCombine struct {
	proto.ArchiveLoginScope
	RecoverySessionID string                      `json:"recovery_session_id"`
	Decision          *proto.GroupRewrapDecision  `json:"decision,omitempty"`
	RewrappedShares   []proto.RewrappedShareInput `json:"rewrapped_shares"`
	WrappedOldDEKB64  string                      `json:"wrapped_old_dek_b64"`
	WrappingAlg       string                      `json:"wrapping_alg"`
	OwnerAccountID    string                      `json:"owner_account_id"`
	Recipients        []proto.DEKRewrapRecipient  `json:"recipients"`
	GrantContext      *proto.GrantContext         `json:"grant_context,omitempty"`
}

func (r appQuorumCombine) ValidateWrappingAlg() error {
	return proto.ArchiveQuorumCombineAndRewrapRequest{
		WrappingAlg: r.WrappingAlg, RewrappedShares: r.RewrappedShares,
	}.ValidateWrappingAlg()
}

func bindQuorumCombine(_ *Server, _ context.Context, input any) (any, error) {
	in := input.(*appQuorumCombine)
	if in.OwnerAccountID == "" || len(in.Recipients) == 0 {
		return nil, errAppRouteRefused
	}
	for _, recipient := range in.Recipients {
		if recipient.AccountID == "" {
			return nil, errAppRouteRefused
		}
	}
	return proto.ArchiveQuorumCombineAndRewrapRequest{
		ArchiveLoginScope: in.ArchiveLoginScope,
		RecoverySessionID: in.RecoverySessionID, Decision: in.Decision,
		RewrappedShares:  in.RewrappedShares,
		WrappedOldDEKB64: in.WrappedOldDEKB64,
		WrappingAlg:      in.WrappingAlg,
		OwnerAccountID:   in.OwnerAccountID,
		Recipients:       in.Recipients,
		GrantContext:     in.GrantContext,
	}, nil
}

// liveSessionExpiry reads a live session's expiry under s.mu.
func (s *Server) liveSessionExpiry(token string) (time.Time, time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sessions[token]
	now := s.now()
	if !ok || !now.Before(current.expires) {
		return time.Time{}, now, false
	}
	return current.expires, now, true
}

// sessionUnchangedOrDropLease reports whether the session a claim read is
// still there with the same expiry. If not, it drops any lease bound to it
// under the same hold of s.mu that a close or a rotation takes, so the drop
// cannot interleave with a new session's claim on the same token.
func (s *Server) sessionUnchangedOrDropLease(token string, expires time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sessions[token]
	if ok && current.expires.Equal(expires) && s.now().Before(current.expires) {
		return true
	}
	s.app.DropChatRuntimeSession(token)
	return false
}
