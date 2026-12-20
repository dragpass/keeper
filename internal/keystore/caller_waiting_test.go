package keystore

import (
	"context"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/chatstate"
	"github.com/dragpass/keeper/internal/keystore/clipboard"
	"github.com/dragpass/keeper/internal/keystore/dispatch"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// touchStore counts every keychain call, reads included.
type touchStore struct {
	SecretStore
	calls atomic.Int32
}

func (s *touchStore) Get(service, account string) (string, error) {
	s.calls.Add(1)
	return s.SecretStore.Get(service, account)
}

func (s *touchStore) Set(service, account, value string) error {
	s.calls.Add(1)
	return s.SecretStore.Set(service, account, value)
}

func (s *touchStore) Delete(service, account string) error {
	s.calls.Add(1)
	return s.SecretStore.Delete(service, account)
}

type leftApp struct {
	app       *App
	store     *touchStore
	clipboard *clipboard.MemoryClipboard
	logs      *testdouble.MemoryLogger
}

func newLeftApp(t *testing.T) leftApp {
	t.Helper()
	t.Setenv(chatstate.RootEnvVar, filepath.Join(t.TempDir(), "chat-state"))
	l := leftApp{
		store:     &touchStore{SecretStore: testdouble.NewMemorySecretStore()},
		clipboard: clipboard.NewMemoryClipboard(),
		logs:      testdouble.NewMemoryLogger(),
	}
	l.app = NewApp(Deps{Store: l.store, Clipboard: l.clipboard, Logger: l.logs})
	return l
}

func leftContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func assertCallerGone(t *testing.T, entry string, response proto.BaseResponse, l leftApp) {
	t.Helper()
	gone := callerGone()
	if response.Success || response.ErrorCode != string(errs.ErrCodeInternal) || response.Error != gone.Error {
		t.Errorf("%s ran for a caller that had left: %+v", entry, response)
	}
	if n := l.store.calls.Load(); n != 0 {
		t.Errorf("%s touched the keychain %d time(s) for a caller that had left", entry, n)
	}
	if n := l.clipboard.WriteCount(); n != 0 {
		t.Errorf("%s wrote the clipboard for a caller that had left", entry)
	}
}

// lv173: every registered action, through every entry that carries a caller
// signal, is refused before its handler (and before any keychain call) once
// its caller has left. The check is not a list of destructive actions, so a
// new action cannot escape it by being left off one.
func TestEveryActionIsRefusedOnceItsCallerLeft(t *testing.T) {
	entries := map[string]func(a *App, ctx context.Context, msg []byte) proto.BaseResponse{
		"HandleProxiedRequest": func(a *App, ctx context.Context, msg []byte) proto.BaseResponse {
			return a.HandleProxiedRequest(ctx, msg)
		},
		"HandleAppRequest": func(a *App, ctx context.Context, msg []byte) proto.BaseResponse {
			return a.HandleAppRequest(ctx, "session", "", msg)
		},
		"HandleAppChatWrite": func(a *App, ctx context.Context, msg []byte) proto.BaseResponse {
			return a.HandleAppChatWrite(ctx, "session", "", msg)
		},
		"HandleAppFencedRequest": func(a *App, ctx context.Context, msg []byte) proto.BaseResponse {
			return a.HandleAppFencedRequest(ctx, "session", "", "", true, msg)
		},
		"HandleAppFencedChatWrite": func(a *App, ctx context.Context, msg []byte) proto.BaseResponse {
			return a.HandleAppFencedChatWrite(ctx, "session", "", "", msg)
		},
	}
	actions := dispatch.RegisteredActionNames()
	if len(actions) == 0 {
		t.Fatal("no registered actions")
	}
	for _, action := range actions {
		for name, entry := range entries {
			l := newLeftApp(t)
			response := entry(l.app, leftContext(), []byte(`{"action":"`+action+`","request_id":"left","payload":{}}`))
			assertCallerGone(t, name+" "+action, response, l)
			if response.RequestID != "left" {
				t.Errorf("%s %s: request id not echoed: %q", name, action, response.RequestID)
			}
			if !l.logs.Contains("action refused before dispatch: " + action + " code=internal_error reason=caller_gone") {
				t.Errorf("%s %s: refusal not logged", name, action)
			}
		}
	}
}

// The App entries outside the dispatch registry that take requestMu refuse a
// caller that left, before any keychain call; a composed route never runs
// its first step.
func TestAppEntriesOutsideTheRegistryRefuseOnceTheirCallerLeft(t *testing.T) {
	steps := func(t *testing.T) func(run func([]byte) proto.BaseResponse) (proto.BaseResponse, error) {
		return func(run func([]byte) proto.BaseResponse) (proto.BaseResponse, error) {
			t.Error("a composed route ran a step for a caller that had left")
			return run([]byte(`{"action":"ping"}`)), nil
		}
	}
	entries := map[string]func(t *testing.T, a *App, ctx context.Context) proto.BaseResponse{
		"ChatLoginStatus": func(_ *testing.T, a *App, ctx context.Context) proto.BaseResponse {
			return a.ChatLoginStatus(ctx)
		},
		"PrepareChatLogin": func(_ *testing.T, a *App, ctx context.Context) proto.BaseResponse {
			return a.PrepareChatLogin(ctx, "aW50ZW50LWlkLTE2Ynl0ZXM", "", 0)
		},
		"CommitChatLogin": func(_ *testing.T, a *App, ctx context.Context) proto.BaseResponse {
			return a.CommitChatLogin(ctx, "aW50ZW50LWlkLTE2Ynl0ZXM", "11111111-1111-4111-8111-111111111111", "alias")
		},
		"PrepareChatOnline": func(_ *testing.T, a *App, ctx context.Context) proto.BaseResponse {
			return a.PrepareChatOnline(ctx, "", proto.ChatOnlinePrepareRequest{})
		},
		"ExecuteChatOnline": func(_ *testing.T, a *App, ctx context.Context) proto.BaseResponse {
			return a.ExecuteChatOnline(ctx, "session", "", "", proto.ChatOnlineExecuteRequest{})
		},
		"PrepareMLSAccountOnline": func(_ *testing.T, a *App, ctx context.Context) proto.BaseResponse {
			return a.PrepareMLSAccountOnline(ctx, "", proto.MLSAccountOnlinePrepareRequest{})
		},
		"ExecuteMLSAccountOnline": func(_ *testing.T, a *App, ctx context.Context) proto.BaseResponse {
			return a.ExecuteMLSAccountOnline(ctx, "session", "", "", proto.MLSAccountOnlineExecuteRequest{})
		},
		"VerifyKeyTransparencyAccountEvents": func(_ *testing.T, a *App, ctx context.Context) proto.BaseResponse {
			return a.VerifyKeyTransparencyAccountEvents(ctx, proto.KeyTransparencyMonitorRequest{})
		},
		"HandleAppSteps": func(t *testing.T, a *App, ctx context.Context) proto.BaseResponse {
			response, err := a.HandleAppSteps(ctx, "session", "", steps(t))
			if err != nil {
				t.Errorf("HandleAppSteps: %v", err)
			}
			return response
		},
		"HandleAppFencedSteps": func(t *testing.T, a *App, ctx context.Context) proto.BaseResponse {
			response, err := a.HandleAppFencedSteps(ctx, "session", "", "", steps(t))
			if err != nil {
				t.Errorf("HandleAppFencedSteps: %v", err)
			}
			return response
		},
	}
	for name, entry := range entries {
		l := newLeftApp(t)
		assertCallerGone(t, name, entry(t, l.app, leftContext()), l)
	}

	l := newLeftApp(t)
	claim, failure := l.app.ClaimChatRuntimeBound(leftContext(), "aG9sZGVyLWEtMTZieXRlcw", "session", 60e9, "", "", 0)
	if claim.Granted || failure != string(errs.ErrCodeInternal) {
		t.Errorf("a claim for a caller that had left: %+v, %q", claim, failure)
	}
	if n := l.store.calls.Load(); n != 0 {
		t.Errorf("a claim for a caller that had left touched the keychain %d time(s)", n)
	}
}

// Controls: a caller still waiting is served, and the Native Messaging stdio
// loop (no caller signal) is unchanged.
func TestRequestsWithAWaitingOrUnknownCallerStillRun(t *testing.T) {
	l := newLeftApp(t)
	if response := l.app.HandleProxiedRequest(context.Background(), []byte(`{"action":"request_key_status"}`)); !response.Success {
		t.Fatalf("a proxied request whose caller waits was refused: %+v", response)
	}
	if response := l.app.HandleAppRequest(context.Background(), "", "", []byte(`{"action":"request_key_status"}`)); !response.Success {
		t.Fatalf("an App request whose caller waits was refused: %+v", response)
	}
	if response := l.app.HandleRequest([]byte(`{"action":"request_key_status"}`)); !response.Success {
		t.Fatalf("a stdio request was refused: %+v", response)
	}
	ran := false
	if _, err := l.app.HandleAppSteps(context.Background(), "", "", func(run func([]byte) proto.BaseResponse) (proto.BaseResponse, error) {
		ran = true
		return run([]byte(`{"action":"request_key_status"}`)), nil
	}); err != nil || !ran {
		t.Fatalf("a composed route whose caller waits did not run: %v", err)
	}
}

// leaveOnGet stands in for a keyring read that waits until the caller has
// left: once armed, the first Get of account (any account when empty) ends
// the caller's context before it returns.
type leaveOnGet struct {
	SecretStore
	account string
	cancel  context.CancelFunc
	armed   atomic.Bool
}

func leaveDuringRead(store SecretStore, account string) (*leaveOnGet, context.Context) {
	ctx, cancel := context.WithCancel(context.Background())
	l := &leaveOnGet{SecretStore: store, account: account, cancel: cancel}
	l.armed.Store(true)
	return l, ctx
}

func (s *leaveOnGet) Get(service, account string) (string, error) {
	if (s.account == "" || s.account == account) && s.armed.CompareAndSwap(true, false) {
		s.cancel()
	}
	return s.SecretStore.Get(service, account)
}

// chatLoginRecord is the keychain account the chat sign-in admission reads
// (keychain.ReadChatLogin).
const chatLoginRecord = "chat_login_fence_v1"

func isCallerGone(response proto.BaseResponse) bool {
	gone := callerGone()
	return !response.Success && response.ErrorCode == gone.ErrorCode && response.Error == gone.Error
}

// A gated revoking action (reset_device_identity) whose App left while the
// gate's sign-in read waited is refused before the gate revokes: the
// runtime epoch does not move and the reset does not run.
func TestGatedAdmissionWaitThenCallerGoneDoesNotRevoke(t *testing.T) {
	t.Setenv(chatstate.RootEnvVar, filepath.Join(t.TempDir(), "chat-state"))
	app, clock, store := newLeaseApp(t)
	epoch := claimed(t, app, clock, holderA, sessionA, "")
	if err := store.Set("dragpass-keeper-test", "sentinel", "kept"); err != nil {
		t.Fatal(err)
	}
	leaving, ctx := leaveDuringRead(store, chatLoginRecord)
	app.Store = leaving
	logs := testdouble.NewMemoryLogger()
	app.Logger = logs

	response := app.HandleAppFencedRequest(ctx, sessionA, epoch, "", true, []byte(`{"action":"reset_device_identity","payload":{}}`))
	if !isCallerGone(response) {
		t.Fatalf("a reset whose App left during admission: %+v", response)
	}
	app.chatRuntime.mu.Lock()
	loaded, err := app.currentEpochLocked()
	app.chatRuntime.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if current := loaded.token(); current != epoch {
		t.Fatal("the runtime epoch moved for a request whose App had left")
	}
	if logs.Contains("reset device identity request processing") {
		t.Fatal("the reset ran for a caller that had left")
	}
}

// A claim whose App left while its sign-in read waited neither consumes the
// claim record nor takes the lease.
func TestClaimWhoseCallerLeftDuringAdmissionIsNotGranted(t *testing.T) {
	app, clock, store := newLeaseApp(t)
	leaving, ctx := leaveDuringRead(store, chatLoginRecord)
	app.Store = leaving
	claim, failure := app.ClaimChatRuntimeBound(ctx, holderA, sessionA, farSession(clock), "", "", 0)
	if claim.Granted || failure != string(errs.ErrCodeInternal) {
		t.Fatalf("a claim whose App left during admission: %+v, %q", claim, failure)
	}
	app.Store = store
	if other, failure := app.ClaimChatRuntimeBound(context.Background(), holderB, sessionB, farSession(clock), "", "", 0); !other.Granted || failure != "" {
		t.Fatalf("the abandoned claim kept the lease: %+v, %q", other, failure)
	}
}

// Prepare reads the sign-in and device before it mints a challenge; a
// caller that left meanwhile gets no challenge.
func TestPrepareWhoseCallerLeftDuringItsReadsMintsNoChallenge(t *testing.T) {
	t.Run("chat", func(t *testing.T) {
		f := newOnlineFixture(t)
		leaving, ctx := leaveDuringRead(f.store, "")
		f.app.Store = leaving
		response := f.app.PrepareChatOnline(ctx, "", proto.ChatOnlinePrepareRequest{
			Action: "mls_encrypt", Request: onlineRequest(onlineConv), TokenID: onlineToken, SessionIssuedAtNanos: onlineSession,
		})
		if !isCallerGone(response) {
			t.Fatalf("prepare for a caller that left: %+v", response)
		}
	})
	t.Run("account", func(t *testing.T) {
		f := newOnlineFixture(t)
		call := accountCalls()["mls_device_revoke_sign"]
		leaving, ctx := leaveDuringRead(f.store, "")
		f.app.Store = leaving
		response := f.app.PrepareMLSAccountOnline(ctx, "", proto.MLSAccountOnlinePrepareRequest{
			Action: call.action, Request: call.request, TokenID: onlineToken, SessionIssuedAtNanos: onlineSession,
		})
		if !isCallerGone(response) {
			t.Fatalf("account prepare for a caller that left: %+v", response)
		}
	})
}

// Execute re-reads the sign-in before it consumes the challenge; a caller
// that left meanwhile leaves the challenge for a later valid execution.
func TestExecuteWhoseCallerLeftBeforeTheConsumeKeepsTheChallenge(t *testing.T) {
	t.Run("chat", func(t *testing.T) {
		f := newOnlineFixture(t)
		request := onlineRequest(onlineConv)
		decision := f.decide(t, "mls_encrypt", f.prepare(t, "mls_encrypt", request))
		leaving, ctx := leaveDuringRead(f.store, "")
		f.app.Store = leaving
		response := f.app.ExecuteChatOnline(ctx, sessionA, f.epoch, "", proto.ChatOnlineExecuteRequest{Action: "mls_encrypt", Request: request, Decision: &decision})
		if !isCallerGone(response) {
			t.Fatalf("execute for a caller that left: %+v", response)
		}
		f.app.Store = f.store
		if response := f.execute("mls_encrypt", request, decision); !admitted(response) {
			t.Fatalf("the challenge was consumed for a caller that left: %+v", response)
		}
	})
	t.Run("account", func(t *testing.T) {
		f := newOnlineFixture(t)
		call := accountCalls()["mls_device_revoke_sign"]
		decision := f.decideAccount(t, call, f.prepareAccount(t, call))
		leaving, ctx := leaveDuringRead(f.store, "")
		f.app.Store = leaving
		response := f.app.ExecuteMLSAccountOnline(ctx, sessionA, f.epoch, "", proto.MLSAccountOnlineExecuteRequest{Action: call.action, Request: call.request, Decision: &decision})
		if !isCallerGone(response) {
			t.Fatalf("account execute for a caller that left: %+v", response)
		}
		f.app.Store = f.store
		if response := f.executeAccount(call, call.request, decision); response.ErrorCode == ErrCodeChatOnlineDecisionRefused {
			t.Fatalf("the account challenge was consumed for a caller that left: %+v", response)
		}
	})
}

// After the consume, the protected action still passes the chat gate, whose
// sign-in read may wait on the keyring. A caller that left during that read
// is refused there; the action does not run.
func TestExecuteWhoseCallerLeftDuringTheActionAdmissionDoesNotRunIt(t *testing.T) {
	t.Run("chat", func(t *testing.T) {
		f := newOnlineFixture(t)
		request := onlineRequest(onlineConv)
		decision := f.decide(t, "mls_encrypt", f.prepare(t, "mls_encrypt", request))
		leaving, ctx := leaveDuringRead(f.store, chatLoginRecord)
		f.app.Store = leaving
		response := f.app.ExecuteChatOnline(ctx, sessionA, f.epoch, "", proto.ChatOnlineExecuteRequest{Action: "mls_encrypt", Request: request, Decision: &decision})
		if !isCallerGone(response) {
			t.Fatalf("the protected action ran after its caller left: %+v", response)
		}
	})
	t.Run("account", func(t *testing.T) {
		f := newOnlineFixture(t)
		call := accountCalls()["mls_device_revoke_sign"]
		decision := f.decideAccount(t, call, f.prepareAccount(t, call))
		leaving, ctx := leaveDuringRead(f.store, chatLoginRecord)
		f.app.Store = leaving
		response := f.app.ExecuteMLSAccountOnline(ctx, sessionA, f.epoch, "", proto.MLSAccountOnlineExecuteRequest{Action: call.action, Request: call.request, Decision: &decision})
		if !isCallerGone(response) {
			t.Fatalf("the account action ran after its caller left: %+v", response)
		}
	})
}

// lv193: every registered action, through both Native Messaging entries, is
// refused before its handler (and before any keychain call) when the frame's
// own caller deadline has passed, with no other caller signal.
func TestEveryActionIsRefusedPastItsFrameCallerDeadline(t *testing.T) {
	entries := map[string]func(a *App, msg []byte) proto.BaseResponse{
		"HandleRequest": func(a *App, msg []byte) proto.BaseResponse { return a.HandleRequest(msg) },
		"HandleProxiedRequest": func(a *App, msg []byte) proto.BaseResponse {
			return a.HandleProxiedRequest(context.Background(), msg)
		},
	}
	actions := dispatch.RegisteredActionNames()
	if len(actions) == 0 {
		t.Fatal("no registered actions")
	}
	past := strconv.FormatInt(time.Now().Add(-time.Hour).UnixMilli(), 10)
	for _, action := range actions {
		for name, entry := range entries {
			l := newLeftApp(t)
			response := entry(l.app, []byte(`{"action":"`+action+`","request_id":"late","deadline_unix_ms":`+past+`,"payload":{}}`))
			assertCallerGone(t, name+" "+action, response, l)
			if response.RequestID != "late" {
				t.Errorf("%s %s: request id not echoed: %q", name, action, response.RequestID)
			}
			if !l.logs.Contains("action refused before dispatch: " + action + " code=internal_error reason=caller_gone") {
				t.Errorf("%s %s: caller-gone refusal line not logged", name, action)
			}
		}
	}
}
