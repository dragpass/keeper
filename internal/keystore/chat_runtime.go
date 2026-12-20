// chat_runtime.go — the chat runtime lease: one caller drives chat at a time.
//
// The App (local RPC) and the Extension (Native Messaging, stdio or proxied)
// share this process and its per-conversation state locks, but each runs its
// own chat orchestration: outbox, pending Commit retry, reconciliation. Two
// orchestrators on one device would each take the other's pending Commit for
// a lost answer. The lease makes the choice explicit and process-local:
//
//   - The App claims it for a holder id (one App tab) bound to its local RPC
//     session. Only that session may run a gated action while it holds it.
//   - Chat runs only in the App (independence P4). A Native Messaging frame
//     asking for an App-only action (every gated action but the two
//     revocations, and mls_room_name_open) is refused with
//     chat_app_caller_required before its handler runs, lease or not.
//   - A revocation the Extension ran stamps activity; for
//     ChatRuntimeExtensionWindow after it the App cannot claim.
//
// Admission and the stamp happen under one mutex, so a claim and an Extension
// revocation racing at the same instant are ordered. The mutex is its own,
// not requestMu: a claim must not wait behind a long MLS action.
//
// A revocation (chat_state_purge, reset_device_identity) wins over a live App
// lease: the Extension's is never refused busy, and any caller's moves the
// lease epoch and drops the lease. The App presents the epoch it was granted
// on every gated call, so work it still has in flight after a logout or reset
// is refused with chat_runtime_revoked instead of landing on the erased state.
// The gate runs inside requestMu, the lock every handler runs under, so the
// epoch check and the handler's write are one step with respect to the
// revocation: an App handler already admitted finishes before the purge runs,
// and none is admitted after it.
//
// The epoch record is a keyring item. A read that failed is never taken for
// an absent record, and a revocation is recorded before its action runs, or
// the action is refused (lv200): see currentEpochLocked and
// admitRevocationLocked.
//
// Every grant (a first claim, a renewal, a move to another session) carries a
// new random lease id, and a release names the one it ends (lv74). The holder
// id is shared by the tabs of one App profile, so a release that reaches
// Keeper late, after another tab or a later claim of the same tab got the
// lease, finds another id and ends nothing. The id check and the clearing are
// one step under the lease mutex.

package keystore

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/dragpass/keeper/config"

	"github.com/dragpass/keeper/internal/keystore/dispatch"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

const (
	ChatRuntimeLeaseTTL        = 60 * time.Second
	ChatRuntimeExtensionWindow = 120 * time.Second

	ChatRuntimeRevokedPurged = dispatch.ChatRuntimeRevokedPurged
	ChatRuntimeRevokedReset  = dispatch.ChatRuntimeRevokedReset

	ChatRuntimeHolderApp       = "app"
	ChatRuntimeHolderExtension = "extension"
)

// ChatRuntimeGatedActions returns the gated action names, sorted. Each action
// declares its class where it is registered (dispatch/registry_*.go).
func ChatRuntimeGatedActions() []string {
	return dispatch.ChatRuntimeGatedActions()
}

type chatRuntimeLease struct {
	mu      sync.Mutex
	holder  string
	session string
	expires time.Time
	// leaseID names the current grant; a release must present it.
	bindingGeneration string
	leaseID           string
	extensionAt       time.Time
	// epoch is loaded from the store on first use and moved by revocations.
	epoch       chatRuntimeEpoch
	epochLoaded bool
	// epochUnwritten: the store does not hold epoch yet (its write failed).
	// The next use of the epoch writes it again.
	epochUnwritten bool
}

// chatRuntimeEpoch is persisted so a restart can neither reuse an old value
// nor move it: only a revocation does. ID is random and made when the record
// is first written, so a lost record never re-issues an earlier epoch.
type chatRuntimeEpoch struct {
	ID         string `json:"id"`
	Generation uint64 `json:"generation"`
	Reason     string `json:"reason,omitempty"`
}

func (e chatRuntimeEpoch) token() string {
	return e.ID + "." + strconv.FormatUint(e.Generation, 10)
}

// chatRuntimeEpochAccount is a Keychain slot reset_device_identity does not
// clear: the epoch has to outlive the state it fences.
const chatRuntimeEpochAccount = "chat-runtime-epoch"

func newChatRuntimeEpochID() string {
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// newChatRuntimeLeaseID is 16 random bytes, Base64URL without padding (22
// characters). It is not a secret: it only tells one grant from the next.
func newChatRuntimeLeaseID() string {
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// currentEpochLocked loads the epoch record once per process. It creates the
// record only when the item is absent or its stored value does not parse; a
// fresh record revokes every earlier epoch, which fails closed.
//
// A read that failed for any other reason (a locked keyring, a refused or
// broken keychain call) is not an absent epoch (lv200): it is returned as an
// error, nothing is minted and nothing is written, and the next call reads
// again. Minting there would answer the runtime that holds the stored epoch
// "chat was reset", which makes the App clear its chat records.
func (a *App) currentEpochLocked() (chatRuntimeEpoch, error) {
	l := &a.chatRuntime
	if l.epochLoaded {
		if l.epochUnwritten {
			_ = a.persistEpochLocked()
		}
		return l.epoch, nil
	}
	raw, err := a.Store.Get(config.Service, chatRuntimeEpochAccount)
	switch {
	case err == nil:
		var stored chatRuntimeEpoch
		if json.Unmarshal([]byte(raw), &stored) == nil && stored.ID != "" {
			l.epoch, l.epochLoaded = stored, true
			return l.epoch, nil
		}
		// A damaged record is replaced below.
	case !errors.Is(err, keychain.ErrSecretNotFound):
		return chatRuntimeEpoch{}, err
	}
	l.epoch, l.epochLoaded = chatRuntimeEpoch{ID: newChatRuntimeEpochID()}, true
	_ = a.persistEpochLocked()
	return l.epoch, nil
}

// persistEpochLocked writes the in-memory epoch. A failed write keeps the
// in-memory value and marks it unwritten, so the next use writes it again.
func (a *App) persistEpochLocked() error {
	raw, _ := json.Marshal(a.chatRuntime.epoch)
	err := a.Store.Set(config.Service, chatRuntimeEpochAccount, string(raw))
	a.chatRuntime.epochUnwritten = err != nil
	if err != nil {
		a.Logger.Printf("chat runtime epoch could not be persisted: %v", err)
	}
	return err
}

// revokeLocked moves the epoch and drops the lease after a change that is
// already made: a purge that erased state, a chat login that committed. It
// cannot be refused any more. A stored epoch that cannot be read is replaced
// by a fresh one, which revokes every earlier epoch as a revocation should.
// A failed write is repeated at the next use of the epoch; until one
// succeeds, a Keeper restart reads the epoch of before.
func (a *App) revokeLocked(reason string) {
	l := &a.chatRuntime
	if current, err := a.currentEpochLocked(); err == nil {
		l.epoch = chatRuntimeEpoch{ID: current.ID, Generation: current.Generation + 1, Reason: reason}
	} else {
		l.epoch, l.epochLoaded = chatRuntimeEpoch{ID: newChatRuntimeEpochID(), Reason: reason}, true
	}
	_ = a.persistEpochLocked()
	l.clearLocked()
}

// revokeRecordedLocked moves the epoch for a revocation made at admission,
// before its action runs (lv200). The new epoch is written first: when the
// stored epoch cannot be read or the new one cannot be written, nothing
// moves and the error refuses the action, so nothing is erased under an
// epoch a restart would bring back.
func (a *App) revokeRecordedLocked(reason string) error {
	l := &a.chatRuntime
	current, err := a.currentEpochLocked()
	if err != nil {
		return err
	}
	wasUnwritten := l.epochUnwritten
	l.epoch = chatRuntimeEpoch{ID: current.ID, Generation: current.Generation + 1, Reason: reason}
	if err := a.persistEpochLocked(); err != nil {
		// Back to what it was, including that it may still have to be
		// written: an epoch minted here whose own write failed, or a write
		// just abandoned that the keyring may apply late over it.
		l.epoch = current
		l.epochUnwritten = wasUnwritten || errors.Is(err, keychain.ErrKeyringOutcomeUnknown)
		return err
	}
	l.clearLocked()
	return nil
}

// confirmEpochWritableLocked is the admission check of a revocation that is
// applied only after its action erased something (lv200): the epoch record
// is read and written back unchanged, so an action whose revocation could
// not be recorded now is refused before it erases.
//
// What is written back is what the store holds now, not this process's copy:
// another Keeper process on the same keyring (a standalone Native Messaging
// host) may have recorded a revocation since this one loaded the epoch, and
// writing the older copy would undo it. A newer stored epoch is adopted and
// this process's lease under the old one ends.
func (a *App) confirmEpochWritableLocked() error {
	l := &a.chatRuntime
	if _, err := a.currentEpochLocked(); err != nil {
		return err
	}
	if l.epochUnwritten {
		// The in-memory epoch is the newer one; writing it is the check.
		return a.persistEpochLocked()
	}
	raw, err := a.Store.Get(config.Service, chatRuntimeEpochAccount)
	switch {
	case err == nil:
		var stored chatRuntimeEpoch
		if json.Unmarshal([]byte(raw), &stored) == nil && stored.ID != "" && stored != l.epoch {
			l.epoch = stored
			l.clearLocked()
		}
	case !errors.Is(err, keychain.ErrSecretNotFound):
		return err
	}
	return a.persistEpochLocked()
}

// admitRevocationLocked runs the admission step of a revoking action and
// refuses it with a storage failure when the epoch cannot be recorded.
func (a *App) admitRevocationLocked(action, reason string) (proto.BaseResponse, bool) {
	var err error
	if dispatch.ChatRuntimeRevocationDeferred(action) {
		err = a.confirmEpochWritableLocked()
	} else {
		err = a.revokeRecordedLocked(reason)
	}
	if err != nil {
		return chatRuntimeEpochUnavailable(), false
	}
	return proto.BaseResponse{}, true
}

// chatRuntimeEpochUnavailable answers a call that needed the epoch record
// while the keyring could not read or write it. Nothing was decided: the
// caller keeps what it holds and tries again.
func chatRuntimeEpochUnavailable() proto.BaseResponse {
	return errs.CodeResponse(errs.ErrCodeStorageFailure, "chat runtime epoch storage failed")
}

// revokedReasonLocked is why the current epoch replaced the caller's. A
// record from before reasons were kept says purged, the milder of the two.
func (a *App) revokedReasonLocked() string {
	if reason := a.chatRuntime.epoch.Reason; reason != "" {
		return reason
	}
	return ChatRuntimeRevokedPurged
}

// ChatRuntimeRevokedResponse is the refusal for a stale epoch. The App stops
// that runtime and never retries its work.
func ChatRuntimeRevokedResponse(reason string) proto.BaseResponse {
	return proto.BaseResponse{
		Error:     "chat was reset on this device; this chat runtime is no longer valid",
		ErrorCode: ErrCodeChatRuntimeRevoked,
		Data:      map[string]string{"reason": reason},
	}
}

func (l *chatRuntimeLease) liveLocked(now time.Time) bool {
	return l.holder != "" && now.Before(l.expires)
}

func (l *chatRuntimeLease) clearLocked() {
	l.holder, l.session, l.expires, l.leaseID, l.bindingGeneration = "", "", time.Time{}, "", ""
}

// ChatRuntimeClaim is the outcome of a claim. When Granted is false,
// BusyHolder names who is in the way, or Revoked says the epoch the caller
// held was revoked and why.
type ChatRuntimeClaim struct {
	Granted   bool
	ExpiresAt time.Time
	Epoch     string
	// LeaseID names this grant; only a release that presents it ends it.
	LeaseID    string
	BusyHolder string
	Revoked    string
	// Unavailable: the stored epoch could not be read, so nothing was
	// decided and nothing granted (lv200). The claim is tried again.
	Unavailable bool
}

// ClaimChatRuntime grants, renews or rebinds the lease for holderID on
// session. The lease never outlives the session: sessionRemaining is how long
// the session has left by its own clock. heldEpoch is the epoch a running
// runtime already holds ("" for a new one); a stale one is refused, so a
// runtime that lived through a revocation cannot re-claim its way back.
func (a *App) ClaimChatRuntime(holderID, session string, sessionRemaining time.Duration, heldEpoch string) ChatRuntimeClaim {
	l := &a.chatRuntime
	l.mu.Lock()
	defer l.mu.Unlock()
	now := a.Clock()
	epoch, err := a.currentEpochLocked()
	if err != nil {
		return ChatRuntimeClaim{Unavailable: true}
	}
	if heldEpoch != "" && heldEpoch != epoch.token() {
		return ChatRuntimeClaim{Revoked: a.revokedReasonLocked()}
	}
	live := l.liveLocked(now)
	switch {
	case live && l.holder != holderID:
		return ChatRuntimeClaim{BusyHolder: ChatRuntimeHolderApp}
	case !live && !l.extensionAt.IsZero() && now.Sub(l.extensionAt) < ChatRuntimeExtensionWindow:
		return ChatRuntimeClaim{BusyHolder: ChatRuntimeHolderExtension}
	}
	expires := now.Add(min(ChatRuntimeLeaseTTL, sessionRemaining))
	l.holder, l.session, l.expires = holderID, session, expires
	// A new id for every grant, a renewal included: a release sent before
	// this claim must not end what this claim got.
	l.leaseID = newChatRuntimeLeaseID()
	return ChatRuntimeClaim{Granted: true, ExpiresAt: expires, Epoch: epoch.token(), LeaseID: l.leaseID}
}

// ReleaseChatRuntime drops the live lease only when holderID holds it on
// session under leaseID, the id of the grant being released. An empty
// leaseID (an App from before lv74) releases nothing: the lease lapses.
func (a *App) ReleaseChatRuntime(holderID, session, leaseID string) bool {
	l := &a.chatRuntime
	l.mu.Lock()
	defer l.mu.Unlock()
	if leaseID == "" || !l.liveLocked(a.Clock()) || l.holder != holderID || l.session != session || l.leaseID != leaseID {
		return false
	}
	l.clearLocked()
	return true
}

// DropChatRuntimeSession drops the lease bound to a local RPC session that was
// closed or expired.
func (a *App) DropChatRuntimeSession(session string) {
	l := &a.chatRuntime
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.holder != "" && l.session == session {
		l.clearLocked()
	}
}

// DropAllChatRuntimeSessions drops the lease when every local RPC session
// went at once (the local secret was rotated).
func (a *App) DropAllChatRuntimeSessions() {
	l := &a.chatRuntime
	l.mu.Lock()
	defer l.mu.Unlock()
	l.clearLocked()
}

// chatRuntimeCaller is who framed a request: the Extension (no session) or
// the App bound to one local RPC session, presenting the epoch it was
// granted. chatWrite gates an otherwise ungated action: the signature of a
// chat write the App is about to send to the server.
type chatRuntimeCaller struct {
	loginGeneration string
	chatWork        bool
	app             bool
	session         string
	epoch           string
	chatWrite       bool
	// onlineDecision is set only by the online decision path after it
	// verified and consumed a decision for this exact call (lv78).
	onlineDecision bool
	// accountOnlineDecision is the same for the account-level MLS actions
	// (lv78 A1b); neither decision admits an action of the other set.
	accountOnlineDecision bool
	// ctx ends when the caller stopped waiting (callerLeft, lv173). Nil
	// for the Native Messaging stdio loop and for the steps of a composed
	// route, which check once before their first step.
	ctx context.Context
	// deadline is the Native Messaging frame's caller deadline on a.Clock
	// (proto.CallerDeadline, lv193); zero when the frame carries none.
	deadline time.Time
	// background is set for a Native Messaging frame whose sender says no
	// user action caused it (proto.BackgroundFrame, lv197): Keeper raises
	// no keyring unlock prompt for it.
	background bool
}

func leaseRequired() proto.BaseResponse {
	return proto.BaseResponse{
		Error:     "this App session does not hold the chat runtime lease",
		ErrorCode: ErrCodeChatRuntimeLeaseRequired,
	}
}

// appCallerRequired refuses a Native Messaging frame an App-only action: chat,
// account entry, or the emergency code seed. The wire code keeps its chat name.
// The caller is known from the transport the frame arrived on (HandleRequest
// versus an authenticated local RPC session), never from the request.
func appCallerRequired() proto.BaseResponse {
	return proto.BaseResponse{
		Error:     "only the DragPass app may run this action",
		ErrorCode: ErrCodeChatAppCallerRequired,
	}
}

// ErrCodeChatOnlineDecisionRequired refuses a protected MLS action that did
// not come through the online decision path; nothing ran.
const ErrCodeChatOnlineDecisionRequired = "chat_online_decision_required"

func onlineDecisionRequired() proto.BaseResponse {
	return proto.BaseResponse{
		Error:     "this chat action needs a current online decision",
		ErrorCode: ErrCodeChatOnlineDecisionRequired,
	}
}

func (a *App) chatRuntimeGate(caller chatRuntimeCaller) dispatch.Gate {
	return func(action string) (proto.BaseResponse, bool) {
		// The gate runs right after requestMu is taken: a request that
		// waited for the lock past its caller is refused before anything.
		if a.callerGaveUp(caller) {
			return callerGone(), false
		}
		if !caller.app && !nativeFramesDriveChat && dispatch.AppOnly(action) {
			return appCallerRequired(), false
		}
		// The kill harness build drives chat over Native frames without the
		// App or the API; every other caller needs a decision (lv78 K3).
		if dispatch.OnlineDecisionRequired(action) && !caller.onlineDecision && (caller.app || !nativeFramesDriveChat) {
			return onlineDecisionRequired(), false
		}
		// lv78 A1b: the account-level MLS actions likewise. The only Native
		// frame exempt is an Extension E2E fixture in a keeper_e2e build
		// (compile time; never a release).
		if dispatch.AccountOnlineDecisionRequired(action) && !caller.accountOnlineDecision &&
			(caller.app || !(nativeFramesDriveChat || dispatch.NativeFixtureExempt(action))) {
			return onlineDecisionRequired(), false
		}
		gated, revocation := dispatch.ChatRuntimeClass(action)
		if !gated && !caller.chatWrite {
			if caller.app && caller.chatWork {
				return a.chatLoginAdmissionWaiting(caller)
			}
			return proto.BaseResponse{}, true
		}
		l := &a.chatRuntime
		l.mu.Lock()
		defer l.mu.Unlock()
		now := a.Clock()
		live := l.liveLocked(now)
		revokes := revocation != ""
		if caller.app {
			if caller.epoch == "" {
				return leaseRequired(), false
			}
			epoch, err := a.currentEpochLocked()
			if err != nil {
				return chatRuntimeEpochUnavailable(), false
			}
			if caller.epoch != epoch.token() {
				return ChatRuntimeRevokedResponse(a.revokedReasonLocked()), false
			}
			if !live || caller.session == "" || l.session != caller.session {
				return leaseRequired(), false
			}
			if refusal, ok := a.chatLoginAdmissionWaiting(caller); !ok {
				return refusal, false
			}
			if revokes {
				if refusal, ok := a.admitRevocationLocked(action, revocation); !ok {
					return refusal, false
				}
			}
			return proto.BaseResponse{}, true
		}
		// A release build reaches here from Native Messaging only with a
		// revocation (logout and reset win, design Q1, Q2): every other gated
		// action is App-only and was refused above. The rest is the kill
		// harness build (nativeFramesDriveChat).
		if revokes {
			if refusal, ok := a.admitRevocationLocked(action, revocation); !ok {
				return refusal, false
			}
			if !dispatch.ChatRuntimeRevocationDeferred(action) {
				l.extensionAt = now
			}
			return proto.BaseResponse{}, true
		}
		if live {
			return proto.BaseResponse{
				Error:     "the DragPass app is running chat on this device",
				ErrorCode: ErrCodeChatRuntimeBusy,
				Data:      map[string]string{"holder": ChatRuntimeHolderApp},
			}, false
		}
		l.extensionAt = now
		return proto.BaseResponse{}, true
	}
}

// chatRuntimeAfter applies a revocation deferred to the handler's answer
// (dispatch.RevocationAfter): a purge revokes the runtime only once it erased
// the state of the sign-in it named.
func (a *App) chatRuntimeAfter(caller chatRuntimeCaller) dispatch.After {
	return func(action string, resp proto.BaseResponse) {
		reason := dispatch.RevocationAfter(action, resp)
		if reason == "" {
			return
		}
		l := &a.chatRuntime
		l.mu.Lock()
		defer l.mu.Unlock()
		a.revokeLocked(reason)
		if !caller.app {
			l.extensionAt = a.Clock()
		}
	}
}
