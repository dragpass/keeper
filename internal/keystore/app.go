// Package keystore — App + Deps: the single wiring point for the Keeper
// process.
//
// **Goal:** external reviewers see production wiring in one place. If a
// handler directly calls global dependencies like `time.Now()` /
// `crypto/rand.Reader` / `keyring.Get(...)`, you have to chase down "how
// is this mocked?". Putting SecretStore / Clock / Rand explicitly on
// App.Deps means:
//
//   - Unit tests can inject a fake store / fake clock / failing rand
//     easily.
//   - When new dependencies are added, adding a field to Deps preserves
//     structural visibility.
//   - main.go's production wiring stays short.
//
// Rand is also passed to handler-facing Deps so key material generation
// failure paths are testable; handlers pass it to crypto.SealAESGCM for IVs.
// The other crypto primitives (RSA, the hybrid wrap, Shamir) still read
// crypto/rand directly.
package keystore

import (
	"context"
	"crypto/rand"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/clipboard"
	"github.com/dragpass/keeper/internal/keystore/handlers"
	"github.com/dragpass/keeper/internal/keystore/keytransparency"
	"github.com/dragpass/keeper/internal/keystore/sessions"
	"github.com/dragpass/keeper/internal/keystore/verifier"
)

// Clock is a function type that returns the current time.
//
// Kept as a type alias (not an interface) because:
//   - GroupSessionStore / RecoverySessionStore already use a
//     `now func() time.Time` field, so the coding style stays
//     consistent.
//   - Production wiring is a one-liner: `Clock(time.Now)` — Go-idiomatic.
//   - Wrapping it in an interface would force mocks to be
//     `func() time.Time { ... }` anyway, just with extra boilerplate.
type Clock = func() time.Time

// Deps bundles dependencies for production wiring + test injection.
//
// Every field is nil-tolerant — NewApp fills in production defaults for
// nil entries. Tests can inject partially by setting just the fields
// they care about.
type Deps struct {
	// Store is the OS Keychain abstraction. Defaults to
	// KeyringSecretStore if nil.
	Store SecretStore
	// Clock is the current-time source. Defaults to time.Now if nil.
	Clock Clock
	// Rand is the random source. Defaults to crypto/rand.Reader if nil.
	// Production paths must not use a deterministic reader (LGPL plan
	// §P1 random-source warning). Tests use it only to inject boundary
	// cases like a fail-on-N reader.
	Rand io.Reader
	// Logger is the structured-log sink. Defaults to StdLogger (delegates
	// to stdlib log) if nil.
	Logger Logger
	// ServerKeyVerifier verifies challenge_token signatures.
	// Defaults to DefaultServerKeyVerifier (wraps VerifyServerSig) if
	// nil.
	ServerKeyVerifier ServerKeyVerifier
	// GroupSessions is the in-memory store that protects raw Group DEKs.
	GroupSessions *sessions.GroupSessionStore
	// RecoverySessions protects restored old private key PEM bytes.
	RecoverySessions *sessions.RecoverySessionStore
	// RecoveryKeySessions protects short-lived RK24 values behind opaque
	// handles. Native Messaging carries only the handle.
	RecoveryKeySessions *sessions.RecoveryKeySessionStore
	// Clipboard is the OS-clipboard abstraction the decrypt-to-clipboard
	// actions write plaintext into. Defaults to the OS clipboard backend
	// if nil. On Init failure, Write fails explicitly.
	Clipboard clipboard.Clipboard
	// MessageChallenges holds the process-local secure-message display
	// challenges. Lives and dies with the process; never persisted.
	MessageChallenges *handlers.MessageChallengeStore
	// GroupDisplayChallenges holds one-use Group display challenges in memory.
	GroupDisplayChallenges    *handlers.GroupDisplayChallengeStore
	GroupRewrapChallenges     *handlers.GroupRewrapChallengeStore
	ArchiveShareChallenges    *handlers.ArchiveShareChallengeStore
	ArchiveRotationChallenges *handlers.ArchiveShareChallengeStore
	ArchiveSplitChallenges    *handlers.ArchiveShareChallengeStore
	ArchiveProofChallenges    *handlers.ArchiveShareChallengeStore
	// AuditAuthorizations holds the receipts and permits the audit actions
	// consumed. Lives and dies with the process; never persisted.
	AuditAuthorizations *handlers.AuditAuthorizationStore
	// CredentialNonces holds the credential execution nonces this process
	// minted. Lives and dies with the process; never persisted.
	CredentialNonces *handlers.CredentialNonceStore
	// OperatorRecoveryProofs holds the one open request for a recovery key
	// proof. Lives and dies with the process; never persisted.
	OperatorRecoveryProofs *handlers.OperatorRecoveryProofStore
	// RecoveryReissueConfirmations holds the one open request for a new
	// recovery key that the password has to confirm. Lives and dies with the
	// process; never persisted.
	RecoveryReissueConfirmations *handlers.RecoveryReissueConfirmationStore
	KeyTransparency              keytransparency.Gate
}

// App is the single wiring container for the Keeper process. Handlers
// access dependencies through App rather than global state.
type App struct {
	Store                        SecretStore
	Clock                        Clock
	Rand                         io.Reader
	Logger                       Logger
	ServerKeyVerifier            ServerKeyVerifier
	GroupSessions                *sessions.GroupSessionStore
	RecoverySessions             *sessions.RecoverySessionStore
	RecoveryKeySessions          *sessions.RecoveryKeySessionStore
	Clipboard                    clipboard.Clipboard
	MessageChallenges            *handlers.MessageChallengeStore
	GroupDisplayChallenges       *handlers.GroupDisplayChallengeStore
	GroupRewrapChallenges        *handlers.GroupRewrapChallengeStore
	ArchiveShareChallenges       *handlers.ArchiveShareChallengeStore
	ArchiveRotationChallenges    *handlers.ArchiveShareChallengeStore
	ArchiveSplitChallenges       *handlers.ArchiveShareChallengeStore
	ArchiveProofChallenges       *handlers.ArchiveShareChallengeStore
	AuditAuthorizations          *handlers.AuditAuthorizationStore
	CredentialNonces             *handlers.CredentialNonceStore
	OperatorRecoveryProofs       *handlers.OperatorRecoveryProofStore
	RecoveryReissueConfirmations *handlers.RecoveryReissueConfirmationStore
	KeyTransparency              keytransparency.Gate
	// ChangeBaselineChallenges holds one-use change-baseline challenges (lv83).
	ChangeBaselineChallenges *handlers.GroupDisplayChallengeStore
	// ChangeCompareChallenges holds one-use comparison challenges (lv83 H1).
	ChangeCompareChallenges *handlers.GroupDisplayChallengeStore

	// chatOnline holds the process-local online decision challenges (lv78).
	chatOnline chatOnlineChallenges
	// accountOnline holds the account-level ones (lv78 A1b), apart from chat.
	accountOnline chatOnlineChallenges

	// requestMu runs every handler one at a time in this process (Native
	// Messaging stdio, proxied hosts, App routes, composed App steps), so
	// handlers need no mutex of their own against each other. Another Keeper
	// process is kept apart only by the keychain process lock
	// (keychain.withPersonalKeyBundleLock), taken inside the keychain helpers;
	// requestMu is always taken first and is never taken under it.
	requestMu   sync.Mutex
	chatRuntime chatRuntimeLease
}

// NewApp builds an App, filling in production defaults for nil fields in
// deps.
//
// Production wiring example:
//
//	app := keystore.NewApp(keystore.Deps{}) // all defaults
//
// Unit test example:
//
//	app := keystore.NewApp(keystore.Deps{
//	    Store: testdouble.NewMemorySecretStore(),
//	    Clock: func() time.Time { return fakeNow },
//	})
//
// StopAdmittingRequests waits for the handler that is running, if any, and
// lets no other start: it takes the request lock and keeps it. A host that
// was told to end calls it before it exits (lv210), so no request is cut in
// the middle of its work. Nothing can be handled after it returns.
func (a *App) StopAdmittingRequests() {
	a.requestMu.Lock()
}

func NewApp(deps Deps) *App {
	app := &App{
		Store:                        deps.Store,
		Clock:                        deps.Clock,
		Rand:                         deps.Rand,
		Logger:                       deps.Logger,
		ServerKeyVerifier:            deps.ServerKeyVerifier,
		GroupSessions:                deps.GroupSessions,
		RecoverySessions:             deps.RecoverySessions,
		RecoveryKeySessions:          deps.RecoveryKeySessions,
		Clipboard:                    deps.Clipboard,
		MessageChallenges:            deps.MessageChallenges,
		GroupDisplayChallenges:       deps.GroupDisplayChallenges,
		GroupRewrapChallenges:        deps.GroupRewrapChallenges,
		ArchiveShareChallenges:       deps.ArchiveShareChallenges,
		ArchiveRotationChallenges:    deps.ArchiveRotationChallenges,
		ArchiveSplitChallenges:       deps.ArchiveSplitChallenges,
		ArchiveProofChallenges:       deps.ArchiveProofChallenges,
		AuditAuthorizations:          deps.AuditAuthorizations,
		CredentialNonces:             deps.CredentialNonces,
		OperatorRecoveryProofs:       deps.OperatorRecoveryProofs,
		RecoveryReissueConfirmations: deps.RecoveryReissueConfirmations,
		KeyTransparency:              deps.KeyTransparency,
	}
	if app.Store == nil {
		app.Store = KeyringSecretStore{}
	}
	if app.Clock == nil {
		app.Clock = time.Now
	}
	if app.Rand == nil {
		app.Rand = rand.Reader
	}
	if app.Logger == nil {
		app.Logger = StdLogger{}
	}
	if app.ServerKeyVerifier == nil {
		// DefaultServerKeyVerifier holds the SecretStore explicitly. The
		// app.Store fallback above runs first, so it's safe to delegate here.
		app.ServerKeyVerifier = verifier.NewDefaultServerKeyVerifier(app.Store)
	}
	if app.GroupSessions == nil {
		app.GroupSessions = sessions.NewGroupSessionStore(sessions.GroupSessionTTL)
	}
	if app.RecoverySessions == nil {
		app.RecoverySessions = sessions.NewRecoverySessionStore(sessions.RecoverySessionTTL)
	}
	if app.RecoveryKeySessions == nil {
		app.RecoveryKeySessions = sessions.NewRecoveryKeySessionStore(sessions.RecoveryKeySessionTTL)
	}
	if app.MessageChallenges == nil {
		app.MessageChallenges = handlers.NewMessageChallengeStore()
	}
	if app.GroupDisplayChallenges == nil {
		app.GroupDisplayChallenges = handlers.NewGroupDisplayChallengeStore()
	}
	if app.ArchiveShareChallenges == nil {
		app.ArchiveShareChallenges = handlers.NewArchiveShareChallengeStore()
	}
	if app.ArchiveRotationChallenges == nil {
		app.ArchiveRotationChallenges = handlers.NewArchiveShareChallengeStore()
	}
	if app.ArchiveSplitChallenges == nil {
		app.ArchiveSplitChallenges = handlers.NewArchiveShareChallengeStore()
	}
	if app.ArchiveProofChallenges == nil {
		app.ArchiveProofChallenges = handlers.NewArchiveShareChallengeStore()
	}
	if app.GroupRewrapChallenges == nil {
		app.GroupRewrapChallenges = handlers.NewGroupRewrapChallengeStore()
	}
	if app.ChangeCompareChallenges == nil {
		app.ChangeCompareChallenges = handlers.NewGroupDisplayChallengeStore()
	}
	if app.ChangeBaselineChallenges == nil {
		app.ChangeBaselineChallenges = handlers.NewGroupDisplayChallengeStore()
	}
	if app.AuditAuthorizations == nil {
		app.AuditAuthorizations = handlers.NewAuditAuthorizationStore()
	}
	if app.CredentialNonces == nil {
		app.CredentialNonces = handlers.NewCredentialNonceStore()
	}
	if app.OperatorRecoveryProofs == nil {
		app.OperatorRecoveryProofs = handlers.NewOperatorRecoveryProofStore()
	}
	if app.RecoveryReissueConfirmations == nil {
		app.RecoveryReissueConfirmations = handlers.NewRecoveryReissueConfirmationStore()
	}
	if app.Clipboard == nil {
		if testing.Testing() {
			// Test default — MemoryClipboard. Production OS clipboard would:
			//   - touch the developer's pasteboard on macOS local (state
			//     pollution + a real Init side effect),
			//   - return NoopClipboard with ErrUnavailable on headless Linux
			//     CI (asymmetric failure).
			// Tests that assert clipboard lifecycle should still inject a
			// MemoryClipboard via Deps explicitly so they can hold the
			// reference; this fallback only protects tests that never touch
			// the clipboard surface from accidental OS interaction.
			app.Clipboard = clipboard.NewMemoryClipboard()
		} else {
			// Production fallback: the OS clipboard
			// (golang.design/x/clipboard). If Init fails (e.g. a Wayland
			// surface is missing), NewProductionClipboard falls back
			// internally to NoopClipboard, but Write returns ErrUnavailable.
			app.Clipboard = clipboard.NewProductionClipboard()
		}
	}
	return app
}

// SweepExpiredArchiveSession destroys a recovery-session key whose trusted
// expiry has passed. The process calls it once at startup, before serving
// any action, so a key left by a crash does not wait for its next use.
func (a *App) SweepExpiredArchiveSession() {
	handlers.SweepExpiredArchiveSession(a.HandlersDeps())
}

// ArchiveSessionSweepInterval is how often a running Keeper sweeps
// recovery-session keys whose trusted expiry has passed.
const ArchiveSessionSweepInterval = time.Minute

// StartArchiveSessionSweeper sweeps every interval until ctx is done. The
// returned channel closes once the sweeper has stopped.
func (a *App) StartArchiveSessionSweeper(ctx context.Context, interval time.Duration) <-chan struct{} {
	ticker := time.NewTicker(interval)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer ticker.Stop()
		handlers.RunArchiveSessionSweeper(ctx, a.HandlersDeps(), ticker.C)
	}()
	return done
}
