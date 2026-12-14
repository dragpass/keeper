package keystore

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"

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
			if !l.logs.Contains("action refused before dispatch: " + action) {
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
