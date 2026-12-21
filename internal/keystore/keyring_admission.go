package keystore

import (
	"context"
	"encoding/json"
	"time"

	"github.com/dragpass/keeper/internal/keystore/dispatch"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/handlers"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// lv175: an unlock prompt is only ever waited for here, at a request entry,
// before App.requestMu or any other Keeper lock is taken. Inside the locks
// the store never prompts: a keyring found locked there fails at once with
// keychain.ErrKeyringLocked. So a prompt nobody answers holds no lock, and
// every other request keeps running.

// stdioUnlockWait bounds the unlock wait of a Native Messaging stdio frame
// that carries no caller deadline (Q2).
const stdioUnlockWait = 30 * time.Second

// unlockMargin is left of a request's deadline after its unlock wait, so a
// request that got the unlock still has time to run and answer (Q2).
const unlockMargin = time.Second

// keyringLocked is the answer of a request whose keyring stayed locked for
// its whole unlock wait. Its own wire code (lv197) lets a client tell the
// user to unlock the keyring instead of reporting a broken Keeper. A keyring
// call that fails inside the locks keeps storage_failure.
func keyringLocked() proto.BaseResponse {
	return errs.CodeResponse(errs.ErrCodeKeyringLocked, "the keyring is locked")
}

// skipsKeyringUnlock reports whether msg names an action the registry
// declares to touch no keyring item (lv197): it is dispatched without the
// unlock wait, so it never raises the system's unlock prompt. A frame that
// does not parse, or names any other action, waits as before.
func skipsKeyringUnlock(msg []byte) bool {
	var frame struct {
		Action string `json:"action"`
	}
	return json.Unmarshal(msg, &frame) == nil && dispatch.SkipsKeyringUnlock(frame.Action)
}

// isDeviceSignout reports whether msg is a device_signout frame that the
// dispatcher would hand to the sign-out handler: the envelope parses as the
// dispatcher parses it and the payload, when there is one, decodes as the
// handler's request. A frame that an unlocked keyring would answer
// validation_error is not a sign-out here either.
func isDeviceSignout(msg []byte) bool {
	var base proto.BaseRequest
	if json.Unmarshal(msg, &base) != nil || base.Action != proto.ActionDeviceSignout {
		return false
	}
	if len(base.Payload) == 0 {
		return true
	}
	var request proto.DeviceSignoutRequest
	return json.Unmarshal(base.Payload, &request) == nil
}

// closeGroupSessionsOfRefusedSignout runs for a device_signout that the
// keyring admission refused, before the refusal is answered (lv207 Q1). The
// handler will not run, but the request names the person's intent: the
// group session handles, which are in memory and each keep a raw Group DEK
// until their TTL, close anyway. Under requestMu, as every handler runs, so
// it cannot close a handle in the middle of another action; the unlock wait
// has ended by now, so nothing waits for a prompt under the lock. The
// refusal is therefore answered only once the action that holds requestMu
// has finished, as an admitted request would be. No keyring item is
// touched, and the sign-out itself stays refused.
func (a *App) closeGroupSessionsOfRefusedSignout(msg []byte) {
	if !isDeviceSignout(msg) {
		return
	}
	a.requestMu.Lock()
	defer a.requestMu.Unlock()
	closed := handlers.CloseAllGroupSessions(a.HandlersDeps())
	a.Logger.Printf("device signout refused before the request lock: closed %d group session(s)", closed)
}

// unlockWait is how long a request may wait for the keyring to be unlocked:
// its remaining deadline (the earlier of ctx's and the frame's caller
// deadline on a.Clock) minus unlockMargin, never below zero; 30 s when it
// has neither.
func (a *App) unlockWait(ctx context.Context, callerDeadline time.Time) time.Duration {
	wait, bounded := stdioUnlockWait, false
	if ctx != nil {
		if d, ok := ctx.Deadline(); ok {
			wait, bounded = time.Until(d), true
		}
	}
	if !callerDeadline.IsZero() {
		if left := callerDeadline.Sub(a.Clock()); !bounded || left < wait {
			wait, bounded = left, true
		}
	}
	if bounded {
		wait -= unlockMargin
	}
	return max(wait, 0)
}

// ensureKeyringUnlocked runs before a request entry takes App.requestMu. A
// store without keychain.Unlocker needs nothing. The wait also ends when ctx
// does: a caller that left, or whose frame deadline passed, during it gets
// the caller-gone refusal (lv173, lv193), any other failure keyringLocked.
func (a *App) ensureKeyringUnlocked(ctx context.Context, callerDeadline time.Time) (proto.BaseResponse, bool) {
	return a.admitKeyring(ctx, callerDeadline, a.unlockWait(ctx, callerDeadline))
}

// requireKeyringUnlocked is ensureKeyringUnlocked for a frame the user did
// not cause (lv197): it waits for nothing, so it raises no unlock prompt and
// joins none. A keyring found locked answers keyringLocked at once; an
// unlocked one admits the frame as usual. The Unlocker raises no prompt for
// a ctx that has already ended, which is what a zero wait hands it.
func (a *App) requireKeyringUnlocked(ctx context.Context, callerDeadline time.Time) (proto.BaseResponse, bool) {
	return a.admitKeyring(ctx, callerDeadline, 0)
}

func (a *App) admitKeyring(ctx context.Context, callerDeadline time.Time, wait time.Duration) (proto.BaseResponse, bool) {
	unlocker, ok := a.Store.(keychain.Unlocker)
	if !ok {
		return proto.BaseResponse{}, true
	}
	parent := ctx
	if parent == nil {
		parent = context.Background()
	}
	waitCtx, cancel := context.WithTimeout(parent, wait)
	defer cancel()
	if wait <= 0 {
		// No wait must be an ended ctx whatever the parent's own timer
		// did: it is what keeps the Unlocker from raising a prompt.
		cancel()
	}
	if unlocker.EnsureUnlocked(waitCtx) == nil {
		return proto.BaseResponse{}, true
	}
	if a.callerGaveUp(chatRuntimeCaller{ctx: ctx, deadline: callerDeadline}) {
		return callerGone(), false
	}
	return keyringLocked(), false
}

// refuseBeforeLock answers msg with refusal through the dispatcher's
// refusal path (request id echoed, refusal logged with its code), without
// App.requestMu: a refusing gate runs no handler and touches no state.
func (a *App) refuseBeforeLock(msg []byte, refusal proto.BaseResponse) proto.BaseResponse {
	refuse := func(string) (proto.BaseResponse, bool) { return refusal, false }
	return dispatch.HandleRequestGatedAfter(a.Logger, a.HandlersDeps(), msg, refuse, nil)
}

// logRefusedBeforeLock logs the unlock refusal of an entry that has no
// action frame to echo: the entry and the code only.
func (a *App) logRefusedBeforeLock(entry string, refusal proto.BaseResponse) proto.BaseResponse {
	a.Logger.Printf("%s refused before the request lock: %s", entry, dispatch.RefusalLogFields(refusal))
	return refusal
}
