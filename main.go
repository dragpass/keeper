package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/awnumar/memguard"
	"github.com/dragpass/keeper/internal/keystore"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/keytransparency"
	"github.com/dragpass/keeper/internal/keystore/localrpc"
	"github.com/dragpass/keeper/internal/keystore/localsecret"
	"github.com/dragpass/keeper/internal/keystore/proc"
	"github.com/dragpass/keeper/internal/keystore/secure"
	"github.com/dragpass/keeper/internal/keystore/service"
	"github.com/dragpass/keeper/internal/keystore/sessions"
)

// Items stored in the keystore:
// - Server public key (saved on init)
// - device key
// - session code
// - account signing private / public key
// - account encryption private / public key

// API Actions:
// (ping) health check
// (deletedevicekey) delete device key request
// (device_key_status) report whether a device key is stored
// (device_key_ensure) generate and store a device key inside Keeper when absent
// (getpublickey) fetch the account signing public key request

// Signup:
// (auth_signup_prepare) generate the account signing and encryption keys -> return the public keys, their signatures and the wrapped recovery bundle
// (savesessioncode) encrypted session code, Signature -> verify Signature with server public key, decrypt with the account encryption key, save session code -> return session code

// Login:
// (signaliaswithtimestamp) pass Alias -> generate Signature over Alias + Timestamp with the account signing key -> return Signature, Timestamp
// (signchallengetoken) pass Signature, ChallengeToken -> verify Signature with server public key, sign challenge token with the account signing key -> return Signature

// Login on a different device:
// (getpublickey) fetch the account signing public key
// (savesessioncode) save encrypted session code

// Logging policy:
//
//   - For fatal failures just before init() / main() start, use stdlib
//     `log.Fatalf` — the Logger interface has no Fatalf, and log.Fatalf
//     writes to stderr and calls os.Exit(1), which is suitable as a process
//     boot failure signal.
//   - All other informational / warning logs in the normal flow pass through
//     an explicitly constructed App.Logger — unit tests can capture them by
//     injecting MemoryLogger, and a future swap to a structured logger
//     (zerolog, etc.) changes only one place.

func newProcessApp() *keystore.App {
	// An unusable trust file does not stop the process: the extension would
	// only see a dead host. The Keeper keeps running and refuses every key
	// change with key_transparency_trust_invalid instead.
	deps := keystore.Deps{KeyTransparency: keytransparency.LoadGateFromEnv()}
	// Nil unless this is a keeper_e2e build running in E2E mode (e2e_mode.go).
	finishE2E := configureE2E(&deps)
	app := keystore.NewApp(deps)
	if finishE2E != nil {
		finishE2E(app)
	}
	if err := deps.KeyTransparency.ConfigErr; err != nil {
		app.Logger.Printf("key transparency is required but unusable; key changes are refused: %v", err)
	}

	if err := keychain.EnsureServerPublicKey(app.Store, app.Logger); err != nil {
		log.Fatalf("Critical: Failed to ensure server public key: %v", err)
	}
	return prepareProcessApp(app)
}

func main() {
	if err := refuseE2EEnvironment(os.Environ()); err != nil {
		log.Fatal(err)
	}
	// Linux: keyring calls go through Keeper's own Secret Service client,
	// which never prompts inside a keyring call (lv175).
	keychain.UseSecretService()
	if len(os.Args) == 2 && os.Args[1] == "version" {
		printVersion(os.Stdout)
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "service" {
		executable, err := os.Executable()
		if err != nil {
			log.Fatal("Could not locate the Keeper executable")
		}
		if err := service.Manage(os.Args[2], executable); err != nil {
			log.Fatal(err)
		}
		if os.Args[2] == "install" {
			// The service serves only a paired App, so installing it opens
			// the pairing page right away.
			if err := pairApp(defaultAppOrigin, true, os.Stdout); err != nil {
				log.Printf("The service is installed but the pairing page could not be prepared: %v. Run `dragpass-keeper app pair`.", err)
			}
		}
		return
	}
	if len(os.Args) >= 3 && os.Args[1] == "app" {
		if err := runAppCommand(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "operator" {
		if err := runOperatorCommand(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "account" {
		if err := runAccountCommand(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	appService := flag.Bool("app-service", false, "run the local App RPC service")
	trustFile := flag.String("key-transparency-trust-file", "", "load Key Transparency trust configuration from this file")
	flag.Parse()
	if *trustFile != "" {
		if err := os.Setenv(keytransparency.TrustConfigEnv, *trustFile); err != nil {
			log.Fatal("Could not configure Key Transparency trust file")
		}
	}

	// Protect all memguard-managed memory; purge on exit
	memguard.CatchInterrupt()
	defer memguard.Purge()

	// Stdout is sent to the Chrome extension, so we log to Stderr
	log.SetOutput(os.Stderr)
	// After memguard.CatchInterrupt above, which resets every signal
	// registration made before it.
	handleBrokenPipe()
	// Once, before the role is chosen: what ping answers of this binary is
	// what the process was started from. A proxy that takes over later must
	// not read the file then at its path for its own (lv220).
	if err := keystore.LoadBinaryInfo(); err != nil {
		log.Printf("Warning: Failed to calculate binary info: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if !*appService {
		endHostOnSIGTERM()
	}
	var listener net.Listener
	var secret localsecret.Secret
	address, err := localrpc.Address(e2eModeEnabled(os.Getenv) && os.Getenv(localsecret.DirEnvVar) != "", os.Getenv)
	if err != nil {
		log.Fatal(err)
	}
	if *appService {
		if !localRPCEnabled(os.Getenv) {
			log.Fatal("An e2e Keeper runs the App service only with an isolated local secret directory")
		}
		secret, err = localsecret.LoadOrCreate()
		if err != nil {
			log.Fatalf("Local Keeper service could not load its local secret: %v", err)
		}
		listener, err = localrpc.AcquireAppServiceOwner(ctx, address)
		if err != nil {
			log.Fatalf("Local Keeper service could not claim its address: %v", err)
		}
	} else {
		role := localrpc.RoleStandalone
		var proxy *localrpc.NativeProxy
		var loaded localsecret.Secret
		err := errors.New("e2e mode without an isolated local secret directory")
		if localRPCEnabled(os.Getenv) {
			loaded, err = localsecret.LoadOrCreate()
		}
		if err != nil {
			// Without the secret neither local channel can be authenticated, so
			// this host serves its own stdio only, as before the shared owner.
			log.Printf("Keeper local secret unavailable, running standalone: %v", err)
		} else {
			secret = loaded
			role, listener, proxy, err = localrpc.AcquireNativeOwner(address, secret)
			if err != nil {
				log.Fatal("Local Keeper owner could not be established")
			}
		}
		if role == localrpc.RoleProxy {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("Critical Panic Recovered: %v", r)
				}
			}()
			// A proxy whose owner is gone runs the owner choice again
			// (lv210). When that makes this host the owner, or leaves it
			// alone, it gets the process App it skipped at start and serves
			// the rest of its Native Messaging connection in place.
			runNativeProxyMessageLoop(proxy, func(taken net.Listener) func([]byte) keystore.BaseResponse {
				app := startProcessApp(ctx, taken, secret, address)
				return func(message []byte) keystore.BaseResponse {
					resp := app.HandleRequest(message)
					secure.Zeroize(message)
					return resp
				}
			})
			stop()
			finishAdmittedWork()
			return
		}
		if role == localrpc.RoleStandalone {
			log.Printf("Keeper local address is held by an owner that could not be proven; running standalone")
		}
	}
	app := startProcessApp(ctx, listener, secret, address)
	defer func() {
		if r := recover(); r != nil {
			app.Logger.Printf("Critical Panic Recovered: %v", r)
		}
	}()
	if *appService {
		<-ctx.Done()
		return
	}

	runMessageLoop(app)
	// As on SIGTERM: the listener goes first, so another host can take the
	// address while a handler for the App is still finishing here.
	stop()
	finishAdmittedWork()
}

// hostBusy is held by the Native Messaging loop from a frame's handling to
// its answer being written (by the proxy loop too, for a frame it serves in
// place after a takeover), and processApp is the App of this process once
// it has one (a proxy has none until it takes over). endHostOnSIGTERM reads
// both.
var (
	hostBusy   sync.Mutex
	processApp atomic.Pointer[keystore.App]
)

// endHostOnSIGTERM ends a Chrome-launched host on SIGTERM (lv210 O5). The
// signal context of main stops only the App RPC listener and the sweeper,
// so a host used to go on serving its Native Messaging connection and a
// service manager or a person could not stop it without SIGKILL.
//
// It lets the frame being handled finish and its answer be written, then
// waits for any handler still running for the App (an App RPC request) and
// lets no other start, purges the protected memory and exits. The per-user
// service ends through its context instead, and an interrupt is handled by
// memguard.CatchInterrupt as before.
func endHostOnSIGTERM() {
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM)
	go func() {
		<-term
		log.Printf("Keeper received SIGTERM; ending")
		hostBusy.Lock()
		finishAdmittedWork()
		memguard.SafeExit(0)
	}()
}

// finishAdmittedWork is the last step before a host exits, on SIGTERM and
// when its Native Messaging connection closed (the end of its input, or an
// answer it could not write: lv216): the request running for the App
// finishes, as may those already waiting for their turn, and none that
// arrives later starts. A proxy that never took over has no process App
// and nothing to wait for.
func finishAdmittedWork() {
	if app := processApp.Load(); app != nil {
		app.StopAdmittingRequests()
	}
}

// startProcessApp prepares the one App of this process and, when this host
// holds the local address, serves the App RPC on listener. A host that
// starts as the owner, the per-user service, a standalone host (listener
// nil) and a proxy that took over (lv210) all come through here.
func startProcessApp(ctx context.Context, listener net.Listener, secret localsecret.Secret, address string) *keystore.App {
	if err := proc.DisableCoreDumps(); err != nil {
		log.Printf("Warning: Failed to disable core dumps: %v", err)
	}

	app := newProcessApp()
	processApp.Store(app)
	logger := app.Logger

	// Group DEK opaque handle reaper. Sweeps every 1 minute and destroys
	// LockedBuffers, even for handles that the Extension forgot to close
	// explicitly. Started identically in a keeper_e2e build — keeps flow
	// consistent with production.
	app.GroupSessions.StartReaper(sessions.GroupSessionReaperInterval)

	// Recovery PEM opaque handle reaper.
	app.RecoverySessions.StartReaper(sessions.RecoverySessionReaperInterval)
	app.RecoveryKeySessions.StartReaper(sessions.RecoveryKeySessionReaperInterval)

	// Recovery-session keys whose trusted expiry passed while this process
	// runs (lv100 F1, D1); stops with ctx.
	app.StartArchiveSessionSweeper(ctx, keystore.ArchiveSessionSweepInterval)

	logger.Println("DragPass Keeper started")
	logMLSLibrary(app)
	if listener != nil {
		service, err := localrpc.New(app, localrpc.AppOrigins(os.Getenv), secret)
		if err != nil {
			log.Fatalf("Critical: Failed to configure App RPC: %v", err)
		}
		go func() {
			if err := service.ServeListener(ctx, listener); err != nil {
				logger.Printf("App RPC stopped: %v", err)
			}
		}()
		logger.Printf("Keeper App RPC listening on %s", address)
	}
	return app
}

// localRPCEnabled keeps an e2e Keeper (mock keyring) off the shared loopback
// address unless the test isolated the local secret: otherwise it could proxy
// its traffic to a developer's real Keeper and real Keychain.
func localRPCEnabled(getenv func(string) string) bool {
	return !e2eModeEnabled(getenv) || getenv(localsecret.DirEnvVar) != ""
}

// The loop holds hostBusy from the handling of a frame it serves in place
// until that frame's answer is written, as runMessageLoop does.
func runNativeProxyMessageLoop(proxy *localrpc.NativeProxy, becomeOwner func(net.Listener) func([]byte) keystore.BaseResponse) {
	localrpc.ServeNativeProxy(proxy, os.Stdin, os.Stdout, becomeOwner, &hostBusy)
}

func runMessageLoop(app *keystore.App) {
	logger := app.Logger
	msgr := app.NewMessenger(os.Stdin, os.Stdout)
	for {

		// Read raw message bytes
		msg, err := msgr.ReadMessage()
		if err != nil {
			if err == io.EOF {
				logger.Println("Chrome extension closed the connection")
				break
			}
			logger.Printf("Failed to read message: %v", err)

			errorResponse := keystore.BaseResponse{
				Success: false,
				Error:   "Native host read error: " + err.Error(),
			}

			if sendErr := msgr.SendResponse(errorResponse); sendErr != nil {
				logger.Printf("Failed to send error response: %v", sendErr)
				break
			}
			continue
		}

		// Handle the request. hostBusy is held until the answer is written,
		// so a SIGTERM lets this frame finish first.
		hostBusy.Lock()
		resp := app.HandleRequest(msg)
		secure.Zeroize(msg)

		// Send response
		err = msgr.SendResponse(resp)
		hostBusy.Unlock()
		if err != nil {
			// The browser closed its side of the output (lv216): the
			// connection is over, as at the end of the input.
			logger.Printf("Chrome extension closed the connection: an answer could not be written: %v", err)
			break
		}
	}
}

// prepareProcessApp finishes the process App before main hands it to the App
// RPC service or the message loop: nothing is served until it returns. A
// recovery-session key whose expiry passed while no Keeper ran (a crash, a
// lost App) is destroyed here (lv100 F1).
func prepareProcessApp(app *keystore.App) *keystore.App {
	app.SweepExpiredArchiveSession()
	return app
}
