package keystore

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/dispatch"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// stayLockedStore is a keyring that stays locked: an unlock wait ends locked
// when its ctx does (the prompt nobody answers), and every item call fails
// the way the Linux store does on a locked collection. It counts the unlock
// waits (each stands for a system prompt raised or joined) and the item
// calls that reached it.
type stayLockedStore struct {
	unlocks atomic.Int32
	items   atomic.Int32
}

func (s *stayLockedStore) EnsureUnlocked(ctx context.Context) error {
	s.unlocks.Add(1)
	<-ctx.Done()
	return keychain.ErrKeyringLocked
}

func (s *stayLockedStore) Get(string, string) (string, error) {
	s.items.Add(1)
	return "", keychain.ErrKeyringLocked
}

func (s *stayLockedStore) Set(string, string, string) error {
	s.items.Add(1)
	return keychain.ErrKeyringLocked
}

func (s *stayLockedStore) Delete(string, string) error {
	s.items.Add(1)
	return keychain.ErrKeyringLocked
}

var _ keychain.Unlocker = (*stayLockedStore)(nil)

// promptCountingStore is a locked keyring that tells an unlock wait that
// could raise the system prompt from one that cannot: the Secret Service
// client raises no prompt for a caller whose ctx has already ended
// (secretservice.EnsureUnlocked). Every unlock ends locked.
type promptCountingStore struct {
	stayLockedStore
	prompts atomic.Int32 // unlock waits entered with time left
}

func (s *promptCountingStore) EnsureUnlocked(ctx context.Context) error {
	if ctx.Err() == nil {
		s.prompts.Add(1)
	}
	return s.stayLockedStore.EnsureUnlocked(ctx)
}

// lv197 O1: ping reads no keyring item, so it is answered on a locked
// keyring without the unlock wait: it raises no system prompt, reads no
// item and answers at once, on every entry a ping arrives through. A health
// or version check then works whatever the keyring's state, and a client's
// background heartbeat cannot make the system ask for the keyring password.
func TestPingIsAnsweredOnALockedKeyringWithoutAnUnlockWait(t *testing.T) {
	const ping = `{"action":"ping","request_id":"p"}`
	entries := map[string]func(a *App) proto.BaseResponse{
		"native messaging": func(a *App) proto.BaseResponse { return a.HandleRequest([]byte(ping)) },
		"proxied frame": func(a *App) proto.BaseResponse {
			return a.HandleProxiedRequest(context.Background(), []byte(ping))
		},
		"app session": func(a *App) proto.BaseResponse {
			return a.HandleAppRequest(context.Background(), "session", "", []byte(ping))
		},
	}
	for name, send := range entries {
		t.Run(name, func(t *testing.T) {
			store := &stayLockedStore{}
			app := NewApp(Deps{Store: store, Logger: testdouble.NewMemoryLogger()})

			answered := make(chan proto.BaseResponse, 1)
			go func() { answered <- send(app) }()

			select {
			case resp := <-answered:
				if !resp.Success || resp.RequestID != "p" {
					t.Fatalf("ping on a locked keyring: %+v, want its answer", resp)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("ping waited for the keyring to be unlocked")
			}
			if n := store.unlocks.Load(); n != 0 {
				t.Errorf("ping asked for the keyring to be unlocked %d time(s), want none", n)
			}
			if n := store.items.Load(); n != 0 {
				t.Errorf("ping made %d keyring item call(s), want none", n)
			}
		})
	}
}

// group_session_close drops a Group DEK handle that lives only in memory. It
// reads no keyring item, so it is answered on a locked keyring without the
// unlock wait (lv197 round B2): the Extension closes its handles when the
// screen locks and when its session ends, which is when the keyring may be
// locked as well. Waiting, the close raised the system prompt with no user
// action and was then refused, and the handle stayed open until its TTL.
func TestGroupSessionCloseRunsOnALockedKeyringWithoutAnUnlockWait(t *testing.T) {
	entries := map[string]func(a *App, frame []byte) proto.BaseResponse{
		"native messaging": func(a *App, frame []byte) proto.BaseResponse { return a.HandleRequest(frame) },
		"proxied frame": func(a *App, frame []byte) proto.BaseResponse {
			return a.HandleProxiedRequest(context.Background(), frame)
		},
		"background frame": func(a *App, frame []byte) proto.BaseResponse {
			marked := append([]byte(`{"background":true,`), frame[1:]...)
			return a.HandleRequest(marked)
		},
		// The entry the App's /v1/group-dek/close route takes: a fenced
		// request that is not chat work.
		"app route": func(a *App, frame []byte) proto.BaseResponse {
			return a.HandleAppFencedRequest(context.Background(), "session", "", "generation", false, frame)
		},
	}
	for name, send := range entries {
		t.Run(name, func(t *testing.T) {
			store := &stayLockedStore{}
			app := NewApp(Deps{Store: store, Logger: testdouble.NewMemoryLogger()})
			handle, _, err := app.GroupSessions.Open(make([]byte, 32))
			if err != nil {
				t.Fatalf("open a group session: %v", err)
			}
			frame := []byte(fmt.Sprintf(
				`{"action":"group_session_close","request_id":"c","payload":{"group_handle":%s}}`,
				strconv.Quote(handle)))

			answered := make(chan proto.BaseResponse, 1)
			go func() { answered <- send(app, frame) }()
			select {
			case resp := <-answered:
				if !resp.Success || resp.RequestID != "c" {
					t.Fatalf("group_session_close on a locked keyring: %+v, want success", resp)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("group_session_close waited for the keyring to be unlocked")
			}
			if n := app.GroupSessions.Size(); n != 0 {
				t.Errorf("%d group session(s) still open after the close", n)
			}
			if n := store.unlocks.Load(); n != 0 {
				t.Errorf("the close asked for the keyring to be unlocked %d time(s), want none", n)
			}
			if n := store.items.Load(); n != 0 {
				t.Errorf("the close made %d keyring item call(s), want none", n)
			}
		})
	}
}

// The exemption holds only where the gate before the handler reads no
// keyring item either. A chat write and chat work are admitted through the
// chat login state and the chat runtime epoch, which are keyring items: a
// ping sent as one still waits for the unlock and is refused without an item
// call when the keyring stays locked, so a locked keyring is never read there
// as an absent item.
func TestPingAsAChatCallerStillWaitsForTheUnlock(t *testing.T) {
	const ping = `{"action":"ping","request_id":"p"}`
	short := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), 1100*time.Millisecond)
	}
	entries := map[string]func(a *App, ctx context.Context) proto.BaseResponse{
		"chat work": func(a *App, ctx context.Context) proto.BaseResponse {
			return a.HandleAppFencedRequest(ctx, "session", "", "generation", true, []byte(ping))
		},
		"chat write": func(a *App, ctx context.Context) proto.BaseResponse {
			return a.HandleAppChatWrite(ctx, "session", "epoch", []byte(ping))
		},
		"fenced chat write": func(a *App, ctx context.Context) proto.BaseResponse {
			return a.HandleAppFencedChatWrite(ctx, "session", "epoch", "generation", []byte(ping))
		},
	}
	for name, send := range entries {
		t.Run(name, func(t *testing.T) {
			store := &stayLockedStore{}
			app := NewApp(Deps{Store: store, Logger: testdouble.NewMemoryLogger()})
			ctx, cancel := short()
			defer cancel()

			resp := send(app, ctx)

			if resp.Success || resp.ErrorCode != "keyring_locked" {
				t.Fatalf("ping as %s on a locked keyring: %+v, want keyring_locked", name, resp)
			}
			if store.unlocks.Load() != 1 || store.items.Load() != 0 {
				t.Fatalf("unlock waits = %d, item calls = %d; want one wait and no item call",
					store.unlocks.Load(), store.items.Load())
			}
		})
	}
}

// An exempt action must be one the gate admits from memory alone for an
// ordinary caller: not chat-gated, not App-only and without an online
// decision, each of which is decided from keyring-held state.
func TestExemptActionsAreUngated(t *testing.T) {
	for _, action := range dispatch.KeyringUnlockExemptActions() {
		if gated, _ := dispatch.ChatRuntimeClass(action); gated {
			t.Errorf("%s skips the keyring unlock but is chat-gated", action)
		}
		if dispatch.AppOnly(action) || dispatch.OnlineDecisionRequired(action) || dispatch.AccountOnlineDecisionRequired(action) {
			t.Errorf("%s skips the keyring unlock but is App-only or needs an online decision", action)
		}
	}
}

// The exemption is declared per action in the registry and nothing else
// carries it: an action that is not registered keeps the unlock wait, and
// the exempt set is exactly the actions tested above to read no keyring
// item. Adding one means adding it there first.
func TestOnlyDeclaredActionsSkipTheKeyringUnlock(t *testing.T) {
	if dispatch.SkipsKeyringUnlock("no_such_action") || dispatch.SkipsKeyringUnlock("") {
		t.Fatal("an unregistered action skips the keyring unlock")
	}
	want := []string{proto.ActionGroupSessionClose, proto.ActionPing}
	if got := dispatch.KeyringUnlockExemptActions(); !slices.Equal(got, want) {
		t.Fatalf("actions that skip the keyring unlock = %v, want %v", got, want)
	}
}

// An action that needs the keyring still waits for the unlock and is
// refused when the keyring stays locked; it runs nothing.
func TestAnActionThatNeedsTheKeyringStillWaitsForTheUnlock(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	store := &stayLockedStore{}
	app := NewApp(Deps{Store: store, Logger: testdouble.NewMemoryLogger(), Clock: func() time.Time { return now }})

	resp := app.HandleProxiedRequest(context.Background(), []byte(
		`{"action":"device_id_ensure","request_id":"d","deadline_unix_ms":`+
			strconv.FormatInt(now.Add(1100*time.Millisecond).UnixMilli(), 10)+`,"payload":{}}`))

	if resp.Success || resp.ErrorCode != "keyring_locked" || resp.RequestID != "d" {
		t.Fatalf("device_id_ensure on a locked keyring: %+v, want keyring_locked for request d", resp)
	}
	if store.unlocks.Load() != 1 || store.items.Load() != 0 {
		t.Fatalf("unlock waits = %d, item calls = %d; want one wait and no item call", store.unlocks.Load(), store.items.Load())
	}
}

// lv197 O4a: a frame that says the user did not cause it (top-level
// "background": true) never raises the system unlock prompt. On a locked
// keyring it is refused keyring_locked at once, without an item call, on the
// stdio loop and through a proxy host. The same frame without the mark still
// waits, so the user's own action still gets the prompt.
func TestBackgroundFrameOnALockedKeyringRaisesNoPrompt(t *testing.T) {
	const marked = `{"action":"device_account_status","request_id":"b","background":true}`
	const unmarked = `{"action":"device_account_status","request_id":"u","deadline_unix_ms":%d}`
	entries := map[string]func(a *App, msg string) proto.BaseResponse{
		"native messaging": func(a *App, msg string) proto.BaseResponse { return a.HandleRequest([]byte(msg)) },
		"proxied frame": func(a *App, msg string) proto.BaseResponse {
			return a.HandleProxiedRequest(context.Background(), []byte(msg))
		},
	}
	for name, send := range entries {
		t.Run(name, func(t *testing.T) {
			now := time.Unix(1_900_000_000, 0)
			store := &promptCountingStore{}
			app := NewApp(Deps{Store: store, Logger: testdouble.NewMemoryLogger(), Clock: func() time.Time { return now }})

			started := time.Now()
			resp := send(app, marked)
			if resp.Success || resp.ErrorCode != "keyring_locked" || resp.RequestID != "b" {
				t.Fatalf("background frame on a locked keyring: %+v, want keyring_locked for request b", resp)
			}
			if waited := time.Since(started); waited > 2*time.Second {
				t.Errorf("background frame waited %s for an unlock, want an answer at once", waited)
			}
			if n := store.prompts.Load(); n != 0 {
				t.Errorf("background frame entered %d unlock wait(s) that can prompt, want none", n)
			}
			if n := store.items.Load(); n != 0 {
				t.Errorf("background frame made %d keyring item call(s), want none", n)
			}

			resp = send(app, fmt.Sprintf(unmarked, now.Add(1100*time.Millisecond).UnixMilli()))
			if resp.Success || resp.ErrorCode != "keyring_locked" {
				t.Fatalf("ordinary frame on a locked keyring: %+v, want keyring_locked after its wait", resp)
			}
			if n := store.prompts.Load(); n != 1 {
				t.Errorf("ordinary frame entered %d unlock wait(s) that can prompt, want one", n)
			}
		})
	}
}

// A background frame on an unlocked keyring runs as any other frame: on a
// store without an unlock step (macOS, Windows) and on one whose keyring
// reports unlocked (Linux), which is asked with an ended ctx.
func TestBackgroundFrameRunsOnAnUnlockedKeyring(t *testing.T) {
	const marked = `{"action":"device_account_status","request_id":"b","background":true}`
	unlocked := newUnlockingStore() // not armed: every EnsureUnlocked finds it unlocked
	for name, store := range map[string]keychain.SecretStore{
		"no unlock step":   testdouble.NewMemorySecretStore(),
		"unlocked keyring": unlocked,
	} {
		t.Run(name, func(t *testing.T) {
			app := NewApp(Deps{Store: store, Logger: testdouble.NewMemoryLogger()})
			resp := app.HandleRequest([]byte(marked))
			if !resp.Success || resp.RequestID != "b" {
				t.Fatalf("background frame on an unlocked keyring: %+v, want its answer", resp)
			}
		})
	}
	if unlocked.unlocks.Load() != 1 || unlocked.lastWait() > 0 {
		t.Fatalf("the unlocked keyring was asked %d time(s) with %s left, want once with no time left",
			unlocked.unlocks.Load(), unlocked.lastWait())
	}
}
