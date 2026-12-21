package keystore

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// lv207 Q1 (user, 2026-12-21): a device sign-out refused for the keyring
// before its handler runs still closes the group session handles. They are
// in memory, each keeps a raw Group DEK until its TTL, and the request names
// the person's intent. The sign-out itself failed and says so.
func TestDeviceSignoutRefusedForTheKeyringStillClosesTheGroupHandles(t *testing.T) {
	const signout = `{"action":"device_signout","request_id":"s"}`
	short := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), 1200*time.Millisecond)
	}
	entries := map[string]func(a *App) proto.BaseResponse{
		"background frame": func(a *App) proto.BaseResponse {
			return a.HandleRequest([]byte(`{"background":true,"action":"device_signout","request_id":"s"}`))
		},
		"proxied frame": func(a *App) proto.BaseResponse {
			ctx, cancel := short()
			defer cancel()
			return a.HandleProxiedRequest(ctx, []byte(signout))
		},
		"app route": func(a *App) proto.BaseResponse {
			ctx, cancel := short()
			defer cancel()
			return a.HandleAppRequest(ctx, "session", "", []byte(signout))
		},
	}
	for name, send := range entries {
		t.Run(name, func(t *testing.T) {
			store := &stayLockedStore{}
			app := NewApp(Deps{Store: store, Logger: testdouble.NewMemoryLogger()})
			handle, _, err := app.GroupSessions.Open(bytes.Repeat([]byte{7}, 32))
			if err != nil {
				t.Fatal(err)
			}

			resp := send(app)
			if resp.Success || resp.ErrorCode != string(errs.ErrCodeKeyringLocked) || resp.RequestID != "s" {
				t.Fatalf("sign-out on a locked keyring: %+v, want keyring_locked", resp)
			}
			if err := app.GroupSessions.Use(handle, func([]byte) error { return nil }); err == nil {
				t.Fatal("a group session handle survived a sign-out refused for the keyring")
			}
			if n := store.items.Load(); n != 0 {
				t.Errorf("the refused sign-out made %d keyring item call(s), want none", n)
			}
		})
	}
}

// Only a sign-out: any other action refused for the keyring leaves the
// handles as they are.
func TestAnotherActionRefusedForTheKeyringLeavesTheGroupHandlesOpen(t *testing.T) {
	store := &stayLockedStore{}
	app := NewApp(Deps{Store: store, Logger: testdouble.NewMemoryLogger()})
	handle, _, err := app.GroupSessions.Open(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}

	resp := app.HandleRequest([]byte(`{"background":true,"action":"device_account_status","request_id":"d"}`))
	if resp.Success || resp.ErrorCode != string(errs.ErrCodeKeyringLocked) {
		t.Fatalf("status on a locked keyring: %+v, want keyring_locked", resp)
	}
	if err := app.GroupSessions.Use(handle, func([]byte) error { return nil }); err != nil {
		t.Fatalf("a refused status closed a group session handle: %v", err)
	}
}

// A frame the dispatcher would not run as a sign-out on an unlocked keyring
// closes nothing on a locked one either: the envelope has to parse as the
// dispatcher parses it, and the payload has to decode as the handler's.
func TestMalformedSignoutFrameRefusedForTheKeyringLeavesTheGroupHandlesOpen(t *testing.T) {
	frames := map[string]string{
		"request id of the wrong type": `{"background":true,"action":"device_signout","request_id":1}`,
		"payload that is an array":     `{"background":true,"action":"device_signout","request_id":"s","payload":[1]}`,
		"payload that is a string":     `{"background":true,"action":"device_signout","request_id":"s","payload":"x"}`,
	}
	for name, frame := range frames {
		t.Run(name, func(t *testing.T) {
			app := NewApp(Deps{Store: &stayLockedStore{}, Logger: testdouble.NewMemoryLogger()})
			handle, _, err := app.GroupSessions.Open(bytes.Repeat([]byte{7}, 32))
			if err != nil {
				t.Fatal(err)
			}
			if resp := app.HandleRequest([]byte(frame)); resp.Success {
				t.Fatalf("a malformed sign-out on a locked keyring succeeded: %+v", resp)
			}
			if err := app.GroupSessions.Use(handle, func([]byte) error { return nil }); err != nil {
				t.Fatalf("a malformed sign-out frame closed a group session handle: %v", err)
			}
		})
	}
}

// A caller that left during the unlock wait asked for the sign-out all the
// same: the handles close, and the answer is the caller-gone refusal.
func TestDeviceSignoutWhoseCallerLeftDuringTheUnlockWaitStillClosesTheGroupHandles(t *testing.T) {
	app := NewApp(Deps{Store: &stayLockedStore{}, Logger: testdouble.NewMemoryLogger()})
	handle, _, err := app.GroupSessions.Open(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)

	resp := app.HandleProxiedRequest(ctx, []byte(`{"action":"device_signout","request_id":"s"}`))
	if resp.Success || resp.ErrorCode == string(errs.ErrCodeKeyringLocked) {
		t.Fatalf("sign-out whose caller left: %+v, want the caller-gone refusal", resp)
	}
	if err := app.GroupSessions.Use(handle, func([]byte) error { return nil }); err == nil {
		t.Fatal("a group session handle survived a sign-out whose caller left during the unlock wait")
	}
}
