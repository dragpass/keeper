// mls_chat.go — the MLS chat actions at the protocol edge.
//
// Every action here runs, in order:
//
//	the chat-state gate (size cap → strict decode → validation → binding →
//	  permit window → server signature), exactly authorizeChatState's
//	  → the MLS library is linked
//	  → the permit owner's store opens
//	  → the device session opens as the active leaf, which must belong to
//	    the permit's account
//	  → one chatstate transaction, with every leaf it brings in verified,
//	    and the verifier's pins and newest-declaration records written once
//	    the MLS operation has succeeded and before the state is
//
// so a refusal at any step persists nothing, and an unauthorized caller does
// not even open the state directory.
//
// Nothing here logs a group state, a Commit, a Welcome, a plaintext or the
// length of any of them. The group state holds this device's leaf signature
// secret key.

package handlers

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"unicode/utf8"

	"github.com/dragpass/keeper/internal/keystore/chatstate"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/mls"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/secure"
)

// mlsChat is one action's opened context. close releases the session and the
// store's derived keys.
type mlsChat struct {
	store   *chatstate.Store
	wm      chatstate.ServerWatermark
	session *mls.Session
	leaf    mls.DeviceLeaf
	permit  proto.ChatStatePermit
	conv    string
}

func (c *mlsChat) close() {
	c.session.Close()
	c.store.Close()
}

// openMLSChat runs the whole gate and returns an opened context only when every
// step passed, so no handler can reach the store or the leaf key by skipping
// one.
func openMLSChat(
	d Deps, payload json.RawMessage, req proto.ChatStateBound, maxBytes int,
) (*mlsChat, proto.BaseResponse, bool) {
	if resp, ok := authorizeChatStateCapped(d, payload, req, maxBytes); !ok {
		return nil, resp, false
	}
	if !mls.Available() {
		return nil, errs.CodeResponse(errs.ErrCodeChatMLSCapabilityRequired,
			"this Keeper was built without the MLS library"), false
	}
	permit, _, conversationID := req.ChatStateContext()
	store, wm, resp, ok := openChatStateStore(d, permit)
	if !ok {
		return nil, resp, false
	}
	session, leaf, err := mls.NewDeviceSession(d.Store)
	if err != nil {
		store.Close()
		return nil, mlsSessionFailure(d, err), false
	}
	// The permit says whose chain this is; the leaf says who signs. A leaf of
	// another account would put that account's name on this account's
	// messages.
	if leaf.AccountID != permit.AccountID {
		session.Close()
		store.Close()
		return nil, chatStateNotAuthorized(d, "leaf account"), false
	}
	return &mlsChat{store: store, wm: wm, session: session, leaf: leaf, permit: permit, conv: conversationID}, proto.BaseResponse{}, true
}

func mlsSessionFailure(d Deps, err error) proto.BaseResponse {
	d.Logger.Println("mls chat: the device session could not be opened")
	message := "mls device session could not be opened"
	switch {
	case errors.Is(err, mls.ErrNoLeafKey):
		message = "no active mls leaf key; mls_leaf_declare enroll and promote first"
	case errors.Is(err, mls.ErrLeafKeyUnreadable):
		message = "mls leaf key record is unreadable"
	}
	return errs.CodeResponse(errs.ErrCodeChatMLSFailed, message)
}

func (c *mlsChat) verifier(d Deps, statements []proto.KeyRotationStatement) *MLSLeafVerifier {
	return NewMLSLeafVerifier(d, c.permit.AccountID, statementsByAccount(statements), c.permit.KeyTransparencyEvidence)
}

// localVerifier is verifier for an operation this device starts (a create, a
// Commit build, a Join), with the strict policy applied (mls_strict.go).
func (c *mlsChat) localVerifier(d Deps, statements []proto.KeyRotationStatement) (*MLSLeafVerifier, proto.BaseResponse, bool) {
	strict, err := requireVerifiedPeers(d)
	if err != nil {
		return nil, errs.CodeResponse(errs.ErrCodeStorageFailure, err.Error()), false
	}
	v := c.verifier(d, statements)
	v.requireVerified = strict
	return v, proto.BaseResponse{}, true
}

func statementsByAccount(statements []proto.KeyRotationStatement) map[string][]proto.KeyRotationStatement {
	if len(statements) == 0 {
		return nil
	}
	out := map[string][]proto.KeyRotationStatement{}
	for _, s := range statements {
		out[s.AccountID] = append(out[s.AccountID], s)
	}
	return out
}

// memberKeyPackages decodes the KeyPackages and refuses any whose credential
// is not the account and device the caller asked the server for. Validate has
// already bounded and Base64-checked each one.
func memberKeyPackages(d Deps, members []proto.MLSMemberKeyPackage) ([][]byte, proto.BaseResponse, bool) {
	out := make([][]byte, 0, len(members))
	for _, m := range members {
		kp, err := base64.StdEncoding.DecodeString(m.KeyPackageB64)
		if err != nil {
			return nil, chatStateInvalidInput("key_package_b64 must be valid standard Base64"), false
		}
		account, device, err := mls.KeyPackageIdentity(kp)
		if err != nil {
			return nil, chatStateFailure(d, "key package identity", err), false
		}
		if account != m.AccountID || device != m.DeviceID {
			return nil, mlsLeafUntrustedResponse(d, "key package identity",
				untrusted("key package names a different account or device than the one requested")), false
		}
		out = append(out, kp)
	}
	return out, proto.BaseResponse{}, true
}

func commitResponse(r chatstate.BeginCommitResult, trust []proto.MLSAccountTrust) proto.BaseResponse {
	data := proto.MLSCommitResponseData{
		ClientCommitID:    r.ClientCommitID,
		ExpectedEpoch:     r.ExpectedEpoch,
		CommitB64:         base64.StdEncoding.EncodeToString(r.Commit),
		WelcomeB64:        base64.StdEncoding.EncodeToString(r.Welcome),
		WelcomeReleasable: r.WelcomeReleasable,
		Created:           r.Created,
		Generation:        r.Generation,
		LeafTrust:         trust,
	}
	if r.RoomName != nil {
		data.NameEpoch = r.RoomName.Epoch
		data.NameIVb64 = base64.StdEncoding.EncodeToString(r.RoomName.IV)
		data.NameCiphertextB64 = base64.StdEncoding.EncodeToString(r.RoomName.Ciphertext)
	}
	return proto.BaseResponse{Success: true, Data: data}
}

// roomNameInput decodes an optional room name. Nil means none was given; the
// caller wipes a non-nil result.
func roomNameInput(b64 string) ([]byte, proto.BaseResponse, bool) {
	if b64 == "" {
		return nil, proto.BaseResponse{}, true
	}
	name, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, chatStateInvalidInput("the room name must be valid standard Base64"), false
	}
	if !utf8.Valid(name) {
		secure.Zeroize(name)
		return nil, chatStateInvalidInput("the room name must decode to UTF-8 text"), false
	}
	return name, proto.BaseResponse{}, true
}

// ────────────────────────────────────────────────────────────────────────
// Membership and handshake.
// ────────────────────────────────────────────────────────────────────────

// appContextInput decodes app_context_b64. Validate has already bounded it.
func appContextInput(b64 string) ([]byte, proto.BaseResponse, bool) {
	if b64 == "" {
		return nil, proto.BaseResponse{}, true
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, chatStateInvalidInput("app_context_b64 must be valid standard Base64"), false
	}
	return raw, proto.BaseResponse{}, true
}

// HandleMLSGroupCreate creates the conversation's group and builds the pending
// Add for its first members, in one chatstate transaction.
func HandleMLSGroupCreate(d Deps, payload json.RawMessage) proto.BaseResponse {
	var req proto.MLSGroupCreateRequest
	c, resp, ok := openMLSChat(d, payload, &req, proto.MLSChatMaxRequestBytes)
	if !ok {
		return resp
	}
	defer c.close()

	kps, resp, ok := memberKeyPackages(d, req.Members)
	if !ok {
		return resp
	}
	name, resp, ok := roomNameInput(req.RoomNamePlaintextB64)
	if !ok {
		return resp
	}
	defer secure.Zeroize(name)
	appContext, resp, ok := appContextInput(req.AppContextB64)
	if !ok {
		return resp
	}
	roles, err := rolesPayload(req.Roles)
	if err != nil {
		return chatStateInvalidInput("roles must be one owner and admins, or a DM with none")
	}
	if req.Roles.Kind == proto.MLSRolesKindRoom && !roleSetOwnedBy(req.Roles, c.permit.AccountID) {
		// N11: a new room's creator is its owner, in the authenticated group
		// context from its first epoch; nothing about another room carries over.
		return chatStateInvalidInput("a new room's owner is the account that creates it")
	}
	v, resp, ok := c.localVerifier(d, req.RotationStatements)
	if !ok {
		return resp
	}
	cipher := mls.NewCipher(c.session, v)
	cipher.SetClock(d.Now)
	cipher.SetCreateRoles(roles)
	result, err := c.store.CreateGroup(c.conv, c.wm, chatstate.BeginCommitRequest{
		ClientCommitID: req.ClientCommitID,
		Plan:           chatstate.CommitPlan{AddKeyPackages: kps},
		RoomName:       name,
		AppContext:     appContext,
	}, cipher)
	if err != nil {
		return chatStateFailure(d, "mls group create", err)
	}
	d.Logger.Println("mls group create successful")
	return commitResponse(result, v.Reported())
}

// HandleMLSGroupDiscardUnaccepted drops this device's create that lost the
// race for the conversation's first epoch (chatstate.DiscardUnacceptedGroup).
func HandleMLSGroupDiscardUnaccepted(d Deps, payload json.RawMessage) proto.BaseResponse {
	var req proto.MLSGroupDiscardUnacceptedRequest
	c, resp, ok := openMLSChat(d, payload, &req, proto.ChatStateMaxRequestBytes)
	if !ok {
		return resp
	}
	defer c.close()

	result, err := c.store.DiscardUnacceptedGroup(c.conv, c.wm, req.ClientCommitID)
	if err != nil {
		return chatStateFailure(d, "mls group discard", err)
	}
	d.Logger.Println("mls group discard successful")
	return proto.BaseResponse{Success: true, Data: proto.MLSGroupDiscardUnacceptedResponseData{
		Discarded:  result.Discarded,
		Generation: result.Generation,
	}}
}

// HandleMLSConversationForgetRemoved drops the group state of a conversation
// this device was removed from (chatstate.ForgetRemovedGroup).
func HandleMLSConversationForgetRemoved(d Deps, payload json.RawMessage) proto.BaseResponse {
	var req proto.MLSConversationForgetRemovedRequest
	c, resp, ok := openMLSChat(d, payload, &req, proto.ChatStateMaxRequestBytes)
	if !ok {
		return resp
	}
	defer c.close()

	result, err := c.store.ForgetRemovedGroup(c.conv, c.wm)
	if err != nil {
		return chatStateFailure(d, "mls conversation forget removed", err)
	}
	d.Logger.Println("mls conversation forget removed successful")
	return proto.BaseResponse{Success: true, Data: proto.MLSConversationForgetRemovedResponseData{
		Forgotten:  result.Forgotten,
		Generation: result.Generation,
	}}
}

// replaceMembers decodes the replace entries and pairs each with the key the
// permit names for its account. The credential is checked against the account
// here, as memberKeyPackages checks an Add's; the key is checked against the
// permit where the Commit is built (mls.Cipher.BuildCommit). Validate has
// already required every account to be listed.
func replaceMembers(
	d Deps, members []proto.MLSReplaceMember, listed []proto.ChatStateLeafReplacement,
) ([]chatstate.ReplaceMember, proto.BaseResponse, bool) {
	out := make([]chatstate.ReplaceMember, 0, len(members))
	for _, m := range members {
		kp, err := base64.StdEncoding.DecodeString(m.KeyPackageB64)
		if err != nil {
			return nil, chatStateInvalidInput("key_package_b64 must be valid standard Base64"), false
		}
		account, _, err := mls.KeyPackageIdentity(kp)
		if err != nil {
			return nil, chatStateFailure(d, "key package identity", err), false
		}
		if account != m.AccountID {
			return nil, mlsLeafUntrustedResponse(d, "key package identity",
				untrusted("key package names a different account than the one being replaced")), false
		}
		entry, ok := proto.LeafReplacementFor(listed, m.AccountID)
		if !ok {
			return nil, chatStateInvalidInput("replace names an account the permit does not list"), false
		}
		member := chatstate.ReplaceMember{AccountID: m.AccountID, NewFingerprint: entry.NewSignatureKeyFP, KeyPackage: kp}
		if m.Handover != nil {
			h, err := chatstate.LeafHandoverFromWire(*m.Handover)
			if err != nil {
				return nil, chatStateFailure(d, "mls commit build", err), false
			}
			member.Handover = &h
		}
		out = append(out, member)
	}
	return out, proto.BaseResponse{}, true
}

// HandleMLSCommitBuild builds one pending Commit: an Add, a Remove, a replace
// (design M4.4), or an Update of this device's own leaf.
func HandleMLSCommitBuild(d Deps, payload json.RawMessage) proto.BaseResponse {
	var req proto.MLSCommitBuildRequest
	c, resp, ok := openMLSChat(d, payload, &req, proto.MLSChatMaxRequestBytes)
	if !ok {
		return resp
	}
	defer c.close()

	// Validate has already required exactly one kind. An empty plan is the
	// Update, which is how chatstate.CommitPlan spells it.
	var plan chatstate.CommitPlan
	switch {
	case req.Add != nil:
		kps, resp, ok := memberKeyPackages(d, req.Add)
		if !ok {
			return resp
		}
		plan.AddKeyPackages = kps
	case req.RemoveAccountIDs != nil:
		plan.RemoveAccountIDs = req.RemoveAccountIDs
	case req.Replace != nil:
		members, resp, ok := replaceMembers(d, req.Replace, req.Permit.PendingLeafReplacements)
		if !ok {
			return resp
		}
		plan.Replace = members
	case req.Rejoin != nil:
		members, resp, ok := rejoinMembers(d, req.Rejoin)
		if !ok {
			return resp
		}
		plan.Rejoin = members
	case req.RevokeDevices != nil:
		for _, r := range req.RevokeDevices {
			plan.RevokeDevices = append(plan.RevokeDevices, chatstate.DeviceRef{AccountID: r.AccountID, DeviceID: r.DeviceID})
		}
	}
	plan.UserInitiated = req.UserInitiated
	roles, err := rolesPayload(req.SetRoles)
	if err != nil {
		return chatStateInvalidInput("set_roles must be one owner and admins, or a DM with none")
	}
	plan.SetRoles = roles
	if plan.CommitAAD, err = commitEvidence(req); err != nil {
		return chatStateFailure(d, "mls commit build", err)
	}
	name, resp, ok := roomNameInput(req.RoomNamePlaintextB64)
	if !ok {
		return resp
	}
	defer secure.Zeroize(name)
	appContext, resp, ok := appContextInput(req.AppContextB64)
	if !ok {
		return resp
	}
	v, resp, ok := c.localVerifier(d, req.RotationStatements)
	if !ok {
		return resp
	}
	cipher := mls.NewCipher(c.session, v)
	cipher.SetClock(d.Now)
	evidence := newStatementEvidence(d, c.permit)
	cipher.SetEvidence(evidence)
	result, err := c.store.BeginCommit(c.conv, c.wm, chatstate.BeginCommitRequest{
		ClientCommitID: req.ClientCommitID,
		Plan:           plan,
		ExpectedEpoch:  req.ExpectedEpoch,
		RoomName:       name,
		AppContext:     appContext,

		LoginGeneration: buildLoginGeneration(d),
	}, cipher)
	if err != nil {
		return chatStateFailure(d, "mls commit build", err)
	}
	if err := evidence.commitPins(); err != nil {
		return chatStateFailure(d, "mls commit build", err)
	}
	d.Logger.Println("mls commit build successful")
	return commitResponse(result, v.Reported())
}

// HandleMLSCommitConfirm applies the server's CAS verdict, or, for unknown,
// reports the pending Commit so the caller can ask the server about it.
func HandleMLSCommitConfirm(d Deps, payload json.RawMessage) proto.BaseResponse {
	var req proto.MLSCommitConfirmRequest
	c, resp, ok := openMLSChat(d, payload, &req, proto.MLSChatMaxRequestBytes)
	if !ok {
		return resp
	}
	defer c.close()

	if req.Outcome == proto.MLSCommitOutcomeUnknown {
		pending, found, err := c.store.PendingCommit(c.conv, c.wm)
		if err == nil && !found {
			err = chatstate.ErrNoPendingCommit
		}
		if err == nil && pending.ClientCommitID != req.ClientCommitID {
			err = chatstate.ErrCommitMismatch
		}
		if err != nil {
			return chatStateFailure(d, "mls commit confirm", err)
		}
		return proto.BaseResponse{Success: true, Data: proto.MLSCommitConfirmResponseData{
			Outcome:   req.Outcome,
			Epoch:     pending.ExpectedEpoch,
			CommitB64: base64.StdEncoding.EncodeToString(pending.Commit),
		}}
	}

	var admissionCipher *mls.Cipher
	outcome := chatstate.CommitOutcome{ClientCommitID: req.ClientCommitID, Kind: chatstate.CommitAccepted}
	if req.Outcome == proto.MLSCommitOutcomeSuperseded {
		winner, err := base64.StdEncoding.DecodeString(req.WinnerCommitB64)
		if err != nil {
			return chatStateInvalidInput("winner_commit_b64 must be valid standard Base64")
		}
		outcome.Kind, outcome.WinnerMessage = chatstate.CommitSuperseded, winner
		// The winner's epoch is the one after the pending Commit's, which only
		// the store knows, so its attestation is verified there.
		if a := req.WinnerAttestation; a != nil {
			outcome.VerifyWinnerAttestation = func(epoch uint64) error {
				if !verifyCommitAttestation(d, c.conv, epoch, winner, a) {
					return errAttestationRefused
				}
				if a.Admission != nil {
					admissionCipher.SetVerifiedAdmissionTime(a.Admission.AdmittedAt)
				}
				return nil
			}
		}
	}
	v := c.verifier(d, req.RotationStatements)
	cipher := mls.NewCipher(c.session, v)
	cipher.SetClock(d.Now)
	admissionCipher = cipher
	if req.Outcome == proto.MLSCommitOutcomeAccepted && req.AcceptedAttestation != nil {
		a := req.AcceptedAttestation
		outcome.VerifyAcceptedAttestation = func(epoch uint64, commit []byte) error {
			if !verifyCommitAttestation(d, c.conv, epoch, commit, a) {
				return errAttestationRefused
			}
			if a.Admission != nil {
				cipher.SetVerifiedAdmissionTime(a.Admission.AdmittedAt)
			}
			return nil
		}
	}
	evidence := newStatementEvidence(d, c.permit)
	cipher.SetEvidence(evidence)
	result, err := c.store.ConfirmCommit(c.conv, c.wm, outcome, cipher)
	if err != nil {
		return chatStateFailure(d, "mls commit confirm", err)
	}
	if err := evidence.commitPins(); err != nil {
		return chatStateFailure(d, "mls commit confirm", err)
	}
	d.Logger.Println("mls commit confirm successful")
	data := proto.MLSCommitConfirmResponseData{
		Outcome:           req.Outcome,
		Epoch:             result.Epoch,
		WelcomeReleasable: result.WelcomeReleasable,
		Removed:           result.Removed,
		Generation:        result.Generation,
		LeafTrust:         v.Reported(),
	}
	if w := result.Winner; w != nil {
		data.WinnerAddedAccountIDs = distinctAccounts(w.Added)
		data.WinnerRemovedAccountIDs = distinctAccounts(w.Removed)
	}
	return proto.BaseResponse{Success: true, Data: data}
}

// HandleMLSProcess applies one handshake row: somebody else's Commit.
func HandleMLSProcess(d Deps, payload json.RawMessage) proto.BaseResponse {
	var req proto.MLSProcessRequest
	c, resp, ok := openMLSChat(d, payload, &req, proto.MLSChatMaxRequestBytes)
	if !ok {
		return resp
	}
	defer c.close()

	commit, err := base64.StdEncoding.DecodeString(req.CommitB64)
	if err != nil {
		return chatStateInvalidInput("commit_b64 must be valid standard Base64")
	}
	// Every Commit this integration sends is a PublicMessage
	// (encrypt_control_messages is pinned false), and an application message
	// belongs to the display path, where it is recorded in the history.
	if form, err := mls.WireFormOf(commit); err != nil || form != mls.WireFormPublicMessage {
		return chatStateInvalidInput("commit_b64 is not an MLS PublicMessage")
	}
	if !verifyCommitAttestation(d, c.conv, req.Epoch, commit, req.CommitAttestation) {
		return chatStateNotAuthorized(d, "commit attestation")
	}
	v := c.verifier(d, req.RotationStatements)
	cipher := mls.NewCipher(c.session, v)
	cipher.SetClock(d.Now)
	if req.CommitAttestation != nil && req.CommitAttestation.Admission != nil {
		cipher.SetVerifiedAdmissionTime(req.CommitAttestation.Admission.AdmittedAt)
	}
	evidence := newStatementEvidence(d, c.permit)
	cipher.SetEvidence(evidence)
	result, err := c.store.Receive(c.conv, c.wm, chatstate.ReceiveRequest{
		Seq:           req.Seq,
		Message:       commit,
		Handshake:     true,
		ProducedEpoch: req.Epoch,
	}, cipher)
	if errors.Is(err, chatstate.ErrHandshakeApplied) {
		removed, generation, found, lookupErr := c.store.ConfirmedRemoval(c.conv, c.wm, req.Seq, req.Epoch, commit)
		if lookupErr != nil {
			return chatStateFailure(d, "mls process", lookupErr)
		}
		if found && len(removed) > 0 {
			return proto.BaseResponse{Success: true, Data: proto.MLSProcessResponseData{
				Seq: req.Seq, Epoch: req.Epoch, Generation: generation, RemovedAccountIDs: removed,
			}}
		}
	}
	if err != nil {
		return chatStateFailure(d, "mls process", err)
	}
	if err := evidence.commitPins(); err != nil {
		return chatStateFailure(d, "mls process", err)
	}
	change, hasChange := cipher.LastCommitChange()
	var removedAccountIDs []string
	if hasChange {
		removedAccountIDs = append([]string(nil), change.Removed...)
	}
	d.Logger.Println("mls process successful")
	return proto.BaseResponse{Success: true, Data: proto.MLSProcessResponseData{
		Seq:               req.Seq,
		Epoch:             result.Position.Epoch,
		Removed:           result.Removed,
		Generation:        result.Generation,
		LeafTrust:         v.Reported(),
		RemovedAccountIDs: removedAccountIDs,
	}}
}

// HandleMLSJoin joins the conversation's group from a Welcome.
func HandleMLSJoin(d Deps, payload json.RawMessage) proto.BaseResponse {
	var req proto.MLSJoinRequest
	c, resp, ok := openMLSChat(d, payload, &req, proto.MLSChatMaxRequestBytes)
	if !ok {
		return resp
	}
	defer c.close()

	welcome, err := base64.StdEncoding.DecodeString(req.WelcomeB64)
	if err != nil {
		return chatStateInvalidInput("welcome_b64 must be valid standard Base64")
	}
	v, resp, ok := c.localVerifier(d, req.RotationStatements)
	if !ok {
		return resp
	}
	if err := c.session.JoinFromPool(c.store, c.conv, c.wm, welcome, v, d.Now()); err != nil {
		return chatStateFailure(d, "mls join", err)
	}
	epoch, err := c.session.Epoch()
	if err != nil {
		return chatStateFailure(d, "mls join", err)
	}
	d.Logger.Println("mls join successful")
	return proto.BaseResponse{Success: true, Data: proto.MLSJoinResponseData{Epoch: epoch, LeafTrust: v.Reported()}}
}

// ────────────────────────────────────────────────────────────────────────
// Messages.
//
// mls_decrypt_batch_for_app_display is the chat carve-out's message path
// (proto.MLSDisplayResponseData). What has to hold before any plaintext is
// produced:
//
//	a server-signed conversation-state permit checked for binding, window
//	  and signature before anything is opened. There is no read permit:
//	  decision R2, the Keeper opens these with MLS keys the server never held
//	strict decode and a request cap, at most 200 messages, each ciphertext
//	  bounded to the 8208 bytes the server stores
//	the caller says nothing about binding: no AAD, no key, no position. MLS
//	  framing and the sender's declaration, checked against the generation
//	  the library derived, bind each message
//	only well-formed, non-empty UTF-8 is handed back as a plaintext. A message
//	  that opens and is anything else (bytes a client of another version or a
//	  misbehaving member sent) is answered as unsupported, under its sender,
//	  with no plaintext, and the batch proceeds
//	one failure refuses the whole batch with no partial plaintext and nothing
//	  written
//	every plaintext buffer is zeroized, nothing about one is logged
// ────────────────────────────────────────────────────────────────────────

// isDisplayText is what the display path hands back as a plaintext. The App
// renders a message as text and takes an empty plaintext for a missing one,
// so anything else is answered as unsupported rather than refusing the page:
// one such message would otherwise stop every message after it from showing.
func isDisplayText(plaintext []byte) bool {
	return len(plaintext) > 0 && utf8.Valid(plaintext)
}

// HandleMLSEncrypt encrypts one application message through chatstate.Send:
// the position is consumed, encrypted at and persisted in one locked section.
func HandleMLSEncrypt(d Deps, payload json.RawMessage) proto.BaseResponse {
	var req proto.MLSEncryptRequest
	c, resp, ok := openMLSChat(d, payload, &req, proto.ChatStateMaxRequestBytes)
	if !ok {
		return resp
	}
	defer c.close()

	plaintext, err := base64.StdEncoding.DecodeString(req.PlaintextB64)
	defer secure.Zeroize(plaintext)
	if err != nil {
		return chatStateInvalidInput("plaintext_b64 must be valid standard Base64")
	}
	// The display path refuses a plaintext that is not text, so a message
	// that is not would be sent and never shown.
	if !utf8.Valid(plaintext) {
		return chatStateInvalidInput("plaintext_b64 must decode to UTF-8 text")
	}
	send := chatstate.SendRequest{
		ClientMessageID: req.ClientMessageID,
		Plaintext:       plaintext,
		ExpectedEpoch:   req.ExpectedEpoch,
	}
	strict, err := requireVerifiedPeers(d)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, err.Error())
	}
	if strict {
		send.Admit = sendAdmission(d, c.permit.AccountID, c.session)
	}
	result, err := c.store.Send(c.conv, c.wm, send, mls.NewCipher(c.session, c.verifier(d, nil)))
	if err != nil {
		return chatStateFailure(d, "mls encrypt", err)
	}
	d.Logger.Println("mls encrypt successful")
	pos := result.Entry.Position
	return proto.BaseResponse{Success: true, Data: proto.MLSEncryptResponseData{
		ClientMessageID: result.Entry.ClientMessageID,
		CiphertextB64:   base64.StdEncoding.EncodeToString(result.Entry.Ciphertext),
		Epoch:           pos.Epoch,
		LeafIndex:       pos.SenderLeafIndex,
		ContentType:     string(pos.ContentType),
		Generation:      pos.Generation,
		Created:         result.Created,
	}}
}

// HandleMLSMarkSent binds a sent message's sealed copy to the server's seq.
func HandleMLSMarkSent(d Deps, payload json.RawMessage) proto.BaseResponse {
	var req proto.MLSMarkSentRequest
	c, resp, ok := openMLSChat(d, payload, &req, proto.ChatStateMaxRequestBytes)
	if !ok {
		return resp
	}
	defer c.close()

	result, err := c.store.MarkSent(c.conv, c.wm, req.ClientMessageID, req.Seq)
	if err != nil {
		return chatStateFailure(d, "mls mark sent", err)
	}
	d.Logger.Println("mls mark sent successful")
	return proto.BaseResponse{Success: true, Data: proto.MLSMarkSentResponseData{
		ClientMessageID: req.ClientMessageID,
		Seq:             req.Seq,
		Bound:           result.Bound,
		Generation:      result.Generation,
	}}
}

// HandleMLSDecryptBatchForAppDisplay opens a page of application messages
// for the app's own screen, all or nothing but for a message of this device
// that has no local copy, a message whose copy the history evicted, a
// message from before this device's leaf entered the group, a prior epoch
// message this device can no longer open (chatstate.ReceiveBatch), and a
// message that opens and is not text (isDisplayText).
func HandleMLSDecryptBatchForAppDisplay(d Deps, payload json.RawMessage) proto.BaseResponse {
	var req proto.MLSDecryptBatchForAppDisplayRequest
	c, resp, ok := openMLSChat(d, payload, &req, proto.MLSDecryptMaxRequestBytes)
	if !ok {
		return resp
	}
	defer c.close()

	reqs := make([]chatstate.ReceiveRequest, 0, len(req.Messages))
	for _, m := range req.Messages {
		ciphertext, err := base64.StdEncoding.DecodeString(m.CiphertextB64)
		if err != nil {
			return chatStateInvalidInput("ciphertext_b64 must be valid standard Base64")
		}
		// Commits are applied through mls_process, in epoch order; only an
		// application message belongs on this path.
		if form, err := mls.WireFormOf(ciphertext); err != nil || form != mls.WireFormPrivateMessage {
			return chatStateInvalidInput("ciphertext_b64 is not an MLS PrivateMessage")
		}
		req := chatstate.ReceiveRequest{Seq: m.Seq, Message: ciphertext}
		if epoch, err := mls.PrivateMessageEpoch(ciphertext); err == nil {
			req.FramedEpoch = &epoch
		}
		reqs = append(reqs, req)
	}
	// A message that is not text is still opened and sealed into the history
	// like any other, so its key is consumed once and a re-read answers the
	// same; only the response leaves its bytes out (isDisplayText).
	results, err := c.store.ReceiveBatch(c.conv, c.wm, reqs, nil, mls.NewCipher(c.session, c.verifier(d, nil)))
	defer func() {
		for _, r := range results {
			secure.Zeroize(r.Plaintext)
		}
	}()
	if err != nil {
		return chatStateFailure(d, "mls decrypt batch", err)
	}

	plaintexts := make([]string, len(results))
	items := make([]proto.MLSDisplayItem, len(results))
	for i, r := range results {
		if r.HistoryUnavailable {
			items[i] = proto.MLSDisplayItem{Seq: req.Messages[i].Seq, State: proto.MLSDisplayItemStateHistoryUnavailable}
			continue
		}
		if r.BeforeJoin {
			items[i] = proto.MLSDisplayItem{Seq: req.Messages[i].Seq, State: proto.MLSDisplayItemStateBeforeJoin}
			continue
		}
		if r.EpochUnavailable {
			items[i] = proto.MLSDisplayItem{Seq: req.Messages[i].Seq, State: proto.MLSDisplayItemStateEpochUnavailable}
			continue
		}
		if r.SenderUnavailable {
			items[i] = proto.MLSDisplayItem{Seq: req.Messages[i].Seq, State: proto.MLSDisplayItemStateSenderUnavailable}
			continue
		}
		if r.OwnWithoutCopy {
			items[i] = proto.MLSDisplayItem{
				Seq:             req.Messages[i].Seq,
				State:           proto.MLSDisplayItemStateOwnWithoutCopy,
				SenderAccountID: c.leaf.AccountID,
				SenderDeviceID:  c.leaf.DeviceID,
			}
			continue
		}
		// A copy that cannot say who sent it is refused rather than shown
		// under nobody's name.
		if r.Sender.AccountID == "" || r.Sender.DeviceID == "" {
			return chatStateFailure(d, "mls decrypt batch", chatstate.ErrHistoryUnavailable)
		}
		state := proto.MLSDisplayItemStateShown
		if isDisplayText(r.Plaintext) {
			plaintexts[i] = base64.StdEncoding.EncodeToString(r.Plaintext)
		} else {
			state = proto.MLSDisplayItemStateUnsupported
		}
		items[i] = proto.MLSDisplayItem{
			Seq:             req.Messages[i].Seq,
			State:           state,
			SenderAccountID: r.Sender.AccountID,
			SenderDeviceID:  r.Sender.DeviceID,
			Epoch:           r.Position.Epoch,
			SenderLeafIndex: r.Position.SenderLeafIndex,
			ContentType:     string(r.Position.ContentType),
			Generation:      r.Position.Generation,
			FromHistory:     r.FromHistory,
		}
	}
	d.Logger.Println("mls decrypt batch successful")
	return proto.BaseResponse{Success: true, Data: proto.MLSDisplayResponseData{
		PlaintextB64: plaintexts,
		Items:        items,
	}}
}

// ────────────────────────────────────────────────────────────────────────
// Room names (chatstate/roomname.go).
//
// mls_room_name_open returns its name through the display batch's response
// type and its one plaintext field: the carve-out is widened, not added. The
// gates are the display batch's — a server-signed permit before anything is
// opened, a Keeper-built AAD, UTF-8, zeroized buffers, nothing logged — and
// the key is the confirmed epoch's MLS exporter, which the server never held.
// ────────────────────────────────────────────────────────────────────────

// HandleMLSRoomNameSeal seals a room name under the confirmed epoch.
func HandleMLSRoomNameSeal(d Deps, payload json.RawMessage) proto.BaseResponse {
	var req proto.MLSRoomNameSealRequest
	c, resp, ok := openMLSChat(d, payload, &req, proto.ChatStateMaxRequestBytes)
	if !ok {
		return resp
	}
	defer c.close()

	name, resp, ok := roomNameInput(req.PlaintextB64)
	if !ok {
		return resp
	}
	defer secure.Zeroize(name)
	sealed, err := c.store.SealRoomName(c.conv, c.wm, name, mls.NewCipher(c.session, nil))
	if err != nil {
		return chatStateFailure(d, "mls room name seal", err)
	}
	d.Logger.Println("mls room name seal successful")
	return proto.BaseResponse{Success: true, Data: proto.MLSRoomNameSealResponseData{
		Epoch:             sealed.Epoch,
		NameIVb64:         base64.StdEncoding.EncodeToString(sealed.IV),
		NameCiphertextB64: base64.StdEncoding.EncodeToString(sealed.Ciphertext),
	}}
}

// HandleMLSRoomNameOpen opens a room name sealed for the confirmed epoch.
func HandleMLSRoomNameOpen(d Deps, payload json.RawMessage) proto.BaseResponse {
	var req proto.MLSRoomNameOpenRequest
	c, resp, ok := openMLSChat(d, payload, &req, proto.ChatStateMaxRequestBytes)
	if !ok {
		return resp
	}
	defer c.close()

	iv, err := base64.StdEncoding.DecodeString(req.NameIVb64)
	if err != nil {
		return chatStateInvalidInput("name_iv_b64 must be valid standard Base64")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(req.NameCiphertextB64)
	if err != nil {
		return chatStateInvalidInput("name_ciphertext_b64 must be valid standard Base64")
	}
	name, err := c.store.OpenRoomName(c.conv, c.wm, req.Epoch, iv, ciphertext, mls.NewCipher(c.session, nil))
	defer secure.Zeroize(name)
	if err != nil {
		return chatStateFailure(d, "mls room name open", err)
	}
	if !utf8.Valid(name) {
		d.Logger.Println("mls room name open refused a name that is not text")
		return errs.CodeResponse(errs.ErrCodeChatMLSFailed, "the room name is not text")
	}
	d.Logger.Println("mls room name open successful")
	return proto.BaseResponse{Success: true, Data: proto.MLSDisplayResponseData{
		PlaintextB64: []string{base64.StdEncoding.EncodeToString(name)},
	}}
}

// ────────────────────────────────────────────────────────────────────────
// Status.
// ────────────────────────────────────────────────────────────────────────

// HandleMLSConversationStatus reports the conversation's state without
// changing it.
func HandleMLSConversationStatus(d Deps, payload json.RawMessage) proto.BaseResponse {
	var req proto.MLSConversationStatusRequest
	c, resp, ok := openMLSChat(d, payload, &req, proto.ChatStateMaxRequestBytes)
	if !ok {
		return resp
	}
	defer c.close()

	status, err := c.store.Status(c.conv, c.wm, mls.NewCipher(c.session, nil))
	if err != nil {
		return chatStateFailure(d, "mls conversation status", err)
	}
	data := proto.MLSConversationStatusResponseData{
		Epoch:                 status.Epoch,
		HasGroupState:         status.HasGroupState,
		CommitPending:         status.CommitPending,
		PendingClientCommitID: status.PendingClientCommitID,
		PendingAppContextB64:  appContextOutput(status.PendingAppContext),
		RemovalLatch:          status.RemovalLatch,
		LeafReplacementLatch:  permitLeafReplacements(status.LeafReplacementLatch),
		DeviceRevokeLatch:     wireDeviceRefs(status.DeviceRevokeLatch),
		Roles:                 []proto.MLSRoleEntry{},
		NeedsRekey:            status.NeedsRekey,
		SyncBlocked:           syncBlockWire(status.SyncBlock),
		RekeyCause:            rekeyCauseOf(status),
		RemovedFromGroup:      status.RemovedFromGroup,

		RekeyEpoch:              status.RekeyEpoch,
		RekeyCommitterAccountID: status.RekeyCommitterAccountID,
		RekeyCommitterDeviceID:  status.RekeyCommitterDeviceID,
	}
	if name := status.PendingName; name != nil {
		data.PendingNameEpoch = name.Epoch
		data.PendingNameIVb64 = base64.StdEncoding.EncodeToString(name.IV)
		data.PendingNameCiphertextB64 = base64.StdEncoding.EncodeToString(name.Ciphertext)
	}
	if status.HasGroupState && !status.NeedsRekey {
		data.MemberTrust = c.memberTrust(d)
		c.reportAuthority(d, &data)
	}
	data.UnverifiedAccountIDs = []string{}
	strict, err := requireVerifiedPeers(d)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, err.Error())
	}
	data.RequireVerifiedPeers = strict
	if strict && status.HasGroupState && !status.NeedsRekey {
		unverified, ok := c.unverified(d)
		if !ok {
			return errs.CodeResponse(errs.ErrCodeStorageFailure, "the members could not be held to the strict policy")
		}
		data.UnverifiedAccountIDs = unverified
	}
	return proto.BaseResponse{Success: true, Data: data}
}

func HandleMLSEpochComparison(d Deps, payload json.RawMessage) proto.BaseResponse {
	var req proto.MLSEpochComparisonRequest
	c, resp, ok := openMLSChat(d, payload, &req, proto.ChatStateMaxRequestBytes)
	if !ok {
		return resp
	}
	defer c.close()

	comparison, err := c.store.CompareEpoch(c.conv, c.wm, mls.NewCipher(c.session, nil))
	if err != nil {
		return chatStateFailure(d, "mls epoch comparison", err)
	}
	return proto.BaseResponse{Success: true, Data: proto.MLSEpochComparisonResponseData{
		Epoch: comparison.Epoch, DigestB64: base64.StdEncoding.EncodeToString(comparison.Digest),
	}}
}

// reportAuthority fills the status's authority and roles from the group
// context the session memberTrust loaded. A read that fails leaves authority
// "" rather than naming rules the group may not be under.
func (c *mlsChat) reportAuthority(d Deps, data *proto.MLSConversationStatusResponseData) {
	roles, err := mls.NewCipher(c.session, nil).Authority()
	if err != nil {
		d.Logger.Println("mls conversation status: the group's roles were not read")
		return
	}
	data.Authority = chatstate.AuthorityOf(roles)
	if roles != nil {
		for _, e := range roles.Entries() {
			data.Roles = append(data.Roles, proto.MLSRoleEntry{AccountID: e.AccountID, Role: e.Role})
		}
	}
}

func wireDeviceRefs(refs []chatstate.DeviceRef) []proto.MLSDeviceRef {
	out := make([]proto.MLSDeviceRef, len(refs))
	for i, r := range refs {
		out[i] = proto.MLSDeviceRef{AccountID: r.AccountID, DeviceID: r.DeviceID}
	}
	return out
}

// unverified is mls_conversation_status's unverified_account_ids. Unlike
// member_trust it is what a send would be refused for, so a read that fails
// fails the status rather than reporting nobody.
func (c *mlsChat) unverified(d Deps) ([]string, bool) {
	state, err := c.store.LoadGroupState(c.conv, c.wm)
	if err == nil {
		err = c.session.Load(state)
		secure.Zeroize(state)
	}
	var leaves []mls.Leaf
	if err == nil {
		leaves, err = c.session.Roster()
	}
	var out []string
	if err == nil {
		out, err = unverifiedMembers(d, c.permit.AccountID, leaves)
	}
	if err != nil {
		return nil, false
	}
	if out == nil {
		out = []string{}
	}
	return out, true
}

// memberTrust is mls_conversation_status's member_trust. It is a display
// hint and not a gate, so a read that fails leaves it out rather than failing
// the status the app needs before it sends.
func (c *mlsChat) memberTrust(d Deps) []proto.MLSAccountTrust {
	state, err := c.store.LoadGroupState(c.conv, c.wm)
	if err == nil {
		err = c.session.Load(state)
		secure.Zeroize(state)
	}
	var leaves []mls.Leaf
	if err == nil {
		leaves, err = c.session.Roster()
	}
	var trust []proto.MLSAccountTrust
	if err == nil {
		trust, err = MLSMemberTrust(d, c.permit.AccountID, leaves)
	}
	if err != nil {
		d.Logger.Println("mls conversation status: member trust was not read")
		return nil
	}
	return trust
}

// distinctAccounts is one entry per account, sorted, and nil for none.
func distinctAccounts(ids []string) []string {
	var out []string
	for _, id := range ids {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

func appContextOutput(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func rekeyCauseOf(status chatstate.ConversationStatus) string {
	switch {
	case !status.NeedsRekey:
		return ""
	case status.RekeyCause == "":
		return proto.ChatStateRekeyCauseUnknown
	default:
		return string(status.RekeyCause)
	}
}

func permitLeafReplacements(entries []chatstate.LeafReplacement) []proto.ChatStateLeafReplacement {
	out := make([]proto.ChatStateLeafReplacement, len(entries))
	for i, e := range entries {
		out[i] = proto.ChatStateLeafReplacement{AccountID: e.AccountID, NewSignatureKeyFP: e.NewFingerprint}
	}
	return out
}

// roleSetOwnedBy reports whether a room's role set names account as owner.
func roleSetOwnedBy(set *proto.MLSRoleSet, account string) bool {
	for _, e := range set.Entries {
		if e.Role == proto.MLSRoleOwner {
			return e.AccountID == account
		}
	}
	return false
}
