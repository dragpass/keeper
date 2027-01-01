package localrpc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dragpass/keeper/internal/keystore"
	"github.com/dragpass/keeper/internal/keystore/dispatch"
	"github.com/dragpass/keeper/internal/keystore/localsecret"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/secure"
	"github.com/dragpass/keeper/internal/keystore/version"
)

const maxRequestBytes = 8 * 1024

const maxSessionNonces = 4096
const maxNativeMessageBytes = dispatch.MaxMessageSize

// Version 2 seals every proxied message to a proven owner instance. A v1
// listener cannot answer the health challenge, so a v2 host runs standalone.
const nativeProxyProtocolVersion = 2

const DefaultAddress = "127.0.0.1:47623"

// AddressEnvVar moves an isolated test Keeper to another loopback port so a
// real-process test never touches a Keeper the developer is running. The App
// only ever talks to DefaultAddress.
const AddressEnvVar = "DRAGPASS_KEEPER_LOCAL_ADDRESS"

// Address is DefaultAddress unless an isolated test asked for another
// 127.0.0.1 port.
func Address(isolated bool, getenv func(string) string) (string, error) {
	override := strings.TrimSpace(getenv(AddressEnvVar))
	if override == "" {
		return DefaultAddress, nil
	}
	host, port, err := net.SplitHostPort(override)
	if !isolated || err != nil || host != "127.0.0.1" || port == "" || port == "0" {
		return "", fmt.Errorf("%s must be a 127.0.0.1 port and needs an isolated e2e Keeper", AddressEnvVar)
	}
	return override, nil
}

const NativeExtensionOrigin = "chrome-extension://cmgjlocmnppfpknaipdfodjhbplnhimk"

// AppOrigins lists the origins allowed to open an App session: the deployed
// App and the Extension. Only a keeper_e2e build adds a development origin
// (dev_origin_e2e.go), so a page any local program serves on a dev port
// cannot drive a release Keeper.
func AppOrigins(getenv func(string) string) []string {
	origins := []string{"https://app.dragpass.io", NativeExtensionOrigin}
	if dev := devAppOrigin(getenv); dev != "" {
		origins = append(origins, dev)
	}
	return origins
}

type Server struct {
	app        *keystore.App
	origins    map[string]struct{}
	host       string
	now        func() time.Time
	secret     localsecret.Secret
	appKey     []byte
	proxy      *proxyReceiver
	command    *proxyReceiver
	mu         sync.Mutex
	sessions   map[string]session
	challenges map[string]time.Time
	// onAction observes every action an App route runs. Nil outside tests;
	// it lets a test see inside a route Keeper composes itself.
	onAction func(action string, payload []byte, response proto.BaseResponse)
	// writeTimeout is the server-wide write deadline; longWriteTimeout
	// replaces it per request on routes whose answer can take longer
	// (longWriteRoute).
	writeTimeout     time.Duration
	longWriteTimeout time.Duration
}

type session struct {
	csrf    string
	expires time.Time
	nonces  map[string]time.Time
	// key seals every request and response of this session (channel.go).
	key    []byte
	origin string
	sealed map[string]struct{}
}

type requestSignature struct {
	Method     string `json:"method"`
	Path       string `json:"path"`
	Query      string `json:"query"`
	Timestamp  string `json:"timestamp"`
	Nonce      string `json:"nonce"`
	BodySHA256 string `json:"body_sha256"`
	AccountID  string `json:"account_id"`
	TokenID    string `json:"token_id"`
	DeviceID   string `json:"device_id"`
}

// appSessionRefreshSignature is the App's half of a dp-app-refresh-v1
// canonical. The origin is the paired session's, never the caller's.
type appSessionRefreshSignature struct {
	Timestamp  string `json:"timestamp"`
	Nonce      string `json:"nonce"`
	BodySHA256 string `json:"body_sha256"`
	AppBinding string `json:"app_binding"`
	DeviceID   string `json:"device_id"`
}

func New(app *keystore.App, origins []string, secret localsecret.Secret) (*Server, error) {
	if secret.IsZero() {
		return nil, errors.New("local RPC requires the Keeper local secret")
	}
	allowed := make(map[string]struct{}, len(origins))
	for _, origin := range origins {
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, fmt.Errorf("invalid local RPC origin %q", origin)
		}
		allowed[origin] = struct{}{}
	}
	if len(allowed) == 0 {
		return nil, errors.New("at least one local RPC origin is required")
	}
	instance, err := randomToken()
	if err != nil {
		return nil, err
	}
	return &Server{
		app:        app,
		origins:    allowed,
		now:        time.Now,
		secret:     secret,
		appKey:     secret.AppPairingKey(),
		proxy:      &proxyReceiver{key: secret.NativeProxyKey(), instance: instance, seen: make(map[string]time.Time)},
		command:    &proxyReceiver{key: secret.OperatorCommandKey(), instance: instance, seen: make(map[string]time.Time)},
		sessions:   make(map[string]session),
		challenges: make(map[string]time.Time),

		writeTimeout:     8 * time.Second,
		longWriteTimeout: 60 * time.Second,
	}, nil
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

func (s *Server) ServeListener(ctx context.Context, listener net.Listener) error {
	s.host = listener.Addr().String()
	server := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       8 * time.Second,
		WriteTimeout:      s.writeTimeout,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 * 1024,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	err := server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if _, ok := s.origins[origin]; !ok || r.Host != s.host || !isLoopbackRemote(r.RemoteAddr) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Vary", "Origin")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-DragPass-Local-RPC, X-DragPass-CSRF, Authorization, "+chatRuntimeEpochHeader+", "+chatLoginGenerationHeader)
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodOptions {
		if r.Header.Get("Access-Control-Request-Private-Network") == "true" {
			w.Header().Set("Access-Control-Allow-Private-Network", "true")
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Header.Get("X-DragPass-Local-RPC") != "1" || !isAppFetch(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodPost && longWriteRoute(r.URL.Path) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(s.longWriteTimeout))
	}
	// The request's context ends when its client leaves or when its answer
	// can no longer be written; Keeper then refuses it instead of running it
	// late (lv173). A proxied frame gets its own wait in
	// serveSealedMessage.
	if r.URL.Path != "/v1/native-proxy/message" {
		ctx, cancel := context.WithTimeout(r.Context(), s.requestWriteWait(r))
		defer cancel()
		r = r.WithContext(ctx)
	}
	if r.Method == http.MethodPost {
		if r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
			return
		}
		maxBytes := appSealedLimit(r.URL.Path)
		if r.URL.Path == "/v1/native-proxy/message" {
			maxBytes = sealedLimit()
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
		if err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	if r.URL.Path != "/v1/health" {
		if err := s.refreshSecret(); err != nil {
			http.Error(w, "local secret unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	route, isAppRoute := appRoutes[r.URL.Path]
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/health":
		writeJSON(w, http.StatusOK, map[string]any{
			"version": version.Version,
			"hash":    version.BinaryHash,
		})
	case origin == NativeExtensionOrigin && r.Method == http.MethodGet && r.URL.Path == "/v1/native-proxy/health":
		serveSealedHealth(w, r, s.proxy)
	case origin == NativeExtensionOrigin && r.Method == http.MethodPost && r.URL.Path == "/v1/native-proxy/message":
		s.serveSealedMessage(w, r, s.proxy, s.app.HandleProxiedRequest)
	case origin == NativeExtensionOrigin && r.Method == http.MethodGet && r.URL.Path == operatorCommandChannel+"/health":
		serveSealedHealth(w, r, s.command)
	case origin == NativeExtensionOrigin && r.Method == http.MethodPost && r.URL.Path == operatorCommandChannel+"/message":
		s.serveSealedMessage(w, r, s.command, s.app.HandleOperatorCommand)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/session/challenge":
		s.issueChallenge(w)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/session":
		s.openSession(w, r, origin)
	case r.Method == http.MethodDelete && r.URL.Path == "/v1/session":
		s.closeSession(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/status":
		s.serveStatus(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/request-signature":
		s.signRequest(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/app-session-refresh-signature":
		s.signAppSessionRefresh(w, r)
	case r.Method == http.MethodPost && isAppRoute:
		s.serveAppRoute(w, r, route)
	default:
		http.NotFound(w, r)
	}
}

// requestWriteWait is the write deadline net/http and serveHTTP gave this
// request. It is measured from a moment no earlier than the one the server
// measured from, so a request refused for passing it could not have been
// answered.
func (s *Server) requestWriteWait(r *http.Request) time.Duration {
	if r.Method == http.MethodPost && longWriteRoute(r.URL.Path) {
		return s.longWriteTimeout
	}
	return s.writeTimeout
}

// appRequest is one opened, authenticated App request. epoch is the chat
// runtime epoch the App presented ("" for none).
type appRequest struct {
	session    session
	token      string
	path       string
	nonce      string
	plain      []byte
	epoch      string
	generation string
	// ctx ends when the App stopped waiting for the answer (lv173).
	ctx context.Context
}

// chatRuntimeEpochHeader carries the epoch the App's chat runtime was granted
// at claim. It sits outside the sealed body so every route keeps its action's
// own request shape. It is a fencing token, not a credential: the session
// already authenticates the caller, and the value only lets Keeper tell work
// from before a revocation apart from work after it.
const chatRuntimeEpochHeader = "X-DragPass-Chat-Runtime-Epoch"
const chatLoginGenerationHeader = "X-DragPass-Chat-Login-Generation"

func chatFencedPath(path, generation string) string {
	if generation == "" {
		return path
	}
	return path + "|chat-generation:" + generation
}

var chatRuntimeEpochPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,43}\.[0-9]{1,20}$`)

// openAppRequest authenticates the session, opens the sealed body and refuses
// a replayed envelope. Every answer that is not a sealed 200 is a failure the
// App cannot mistake for the owner's result.
func (s *Server) openAppRequest(w http.ResponseWriter, r *http.Request) (appRequest, bool) {
	defer r.Body.Close()
	token := bearerToken(r)
	now := s.now()
	s.mu.Lock()
	current, ok := s.sessions[token]
	if !ok || !now.Before(current.expires) {
		s.deleteSessionLocked(token)
		s.mu.Unlock()
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return appRequest{}, false
	}
	validCSRF := constantTimeEqual(r.Header.Get("X-DragPass-CSRF"), current.csrf)
	s.mu.Unlock()
	if !validCSRF || r.Header.Get("Origin") != current.origin {
		http.Error(w, "forbidden", http.StatusForbidden)
		return appRequest{}, false
	}
	generation := r.Header.Get(chatLoginGenerationHeader)
	if generation != "" && !leaseIDPattern.MatchString(generation) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return appRequest{}, false
	}
	epoch := r.Header.Get(chatRuntimeEpochHeader)
	if epoch != "" && !chatRuntimeEpochPattern.MatchString(epoch) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return appRequest{}, false
	}
	var envelope sealedEnvelope
	if err := decodeStrict(r.Body, &envelope); err != nil || envelope.Nonce == "" || envelope.Sealed == "" ||
		envelope.Instance != "" || envelope.Timestamp != 0 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return appRequest{}, false
	}
	plain, err := openEnvelope(current.key, envelope, appRequestAAD(current.origin, token, chatFencedPath(r.URL.Path, generation)))
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return appRequest{}, false
	}
	if len(plain) > appPlainLimit(r.URL.Path) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return appRequest{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok = s.sessions[token]
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return appRequest{}, false
	}
	if _, replay := current.sealed[envelope.Nonce]; replay {
		http.Error(w, "replayed request", http.StatusConflict)
		return appRequest{}, false
	}
	if len(current.sealed) >= maxSessionNonces {
		http.Error(w, "session request limit reached", http.StatusTooManyRequests)
		return appRequest{}, false
	}
	current.sealed[envelope.Nonce] = struct{}{}
	return appRequest{session: current, token: token, path: r.URL.Path, nonce: envelope.Nonce, plain: plain, epoch: epoch, generation: generation, ctx: r.Context()}, true
}

// writeSealed answers under the session key, bound to the request it answers.
func (s *Server) writeSealed(w http.ResponseWriter, request appRequest, response proto.BaseResponse) {
	plain, err := json.Marshal(response)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer secure.Zeroize(plain)
	sealed, err := sealEnvelope(request.session.key, appResponseAAD(request.session.origin, request.token, chatFencedPath(request.path, request.generation), request.nonce), plain)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, sealed)
}

func (s *Server) serveStatus(w http.ResponseWriter, r *http.Request) {
	request, ok := s.openAppRequest(w, r)
	if !ok {
		return
	}
	defer secure.Zeroize(request.plain)
	if !bytes.Equal(bytes.TrimSpace(request.plain), []byte("{}")) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	response, err := s.handle(request.ctx, request.token, "request_key_status", nil)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.writeSealed(w, request, response)
}

// serveSealedHealth proves this owner to a caller of the receiver's channel.
func serveSealedHealth(w http.ResponseWriter, r *http.Request, receiver *proxyReceiver) {
	challenge := r.URL.Query().Get("challenge")
	if !validNonce(challenge, 16) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":          version.Version,
		"hash":             version.BinaryHash,
		"protocol_version": nativeProxyProtocolVersion,
		"instance":         receiver.instance,
		"proof":            base64.RawURLEncoding.EncodeToString(healthProof(receiver.currentKey(), challenge, receiver.instance)),
	})
}

// serveSealedMessage opens one message of the receiver's channel, runs handle
// and seals the answer under the same key.
func (s *Server) serveSealedMessage(w http.ResponseWriter, r *http.Request, receiver *proxyReceiver, handle func(context.Context, []byte) proto.BaseResponse) {
	defer r.Body.Close()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	message, requestNonce, proxyKey, err := receiver.open(body, s.now())
	if errors.Is(err, errStaleProxyInstance) {
		http.Error(w, "owner changed", http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	// A credential sink may run longer than the server-wide write deadline;
	// the proxy waits for it (nativeProxyWait), so the owner must too.
	wait := s.writeTimeout
	if actionWait := nativeProxyWait(message); actionWait > wait {
		wait = actionWait
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(wait))
	}
	ctx, cancel := context.WithTimeout(r.Context(), wait)
	defer cancel()
	response, err := json.Marshal(handle(ctx, message))
	secure.Zeroize(message)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer secure.Zeroize(response)
	sealed, err := sealProxyResponse(proxyKey, receiver.instance, requestNonce, response)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(sealed)
}

// issueChallenge hands out a one-time value the App must prove over. A proof
// over the owner's own challenge cannot be captured by a port squatter and
// replayed to the real owner later.
func (s *Server) issueChallenge(w http.ResponseWriter) {
	challenge, err := randomToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	now := s.now()
	s.mu.Lock()
	for value, expires := range s.challenges {
		if !now.Before(expires) {
			delete(s.challenges, value)
		}
	}
	if len(s.challenges) >= maxAppChallenges {
		s.mu.Unlock()
		http.Error(w, "too many pending sessions", http.StatusTooManyRequests)
		return
	}
	expires := now.Add(appChallengeTTL)
	s.challenges[challenge] = expires
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"challenge": challenge, "expires_at": expires.Unix()})
}

type openSessionRequest struct {
	Challenge   string `json:"challenge"`
	ClientNonce string `json:"client_nonce"`
	Proof       string `json:"proof"`
}

func (s *Server) openSession(w http.ResponseWriter, r *http.Request, origin string) {
	defer r.Body.Close()
	var input openSessionRequest
	if err := decodeStrict(r.Body, &input); err != nil || !validNonce(input.ClientNonce, 16) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	now := s.now()
	s.mu.Lock()
	expires, issued := s.challenges[input.Challenge]
	delete(s.challenges, input.Challenge)
	appKey := s.appKey
	s.mu.Unlock()
	if !issued || !now.Before(expires) ||
		!equalMAC(mac(appKey, appOpenLabel, origin, input.Challenge, input.ClientNonce), input.Proof) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	token, err := randomToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	csrf, err := randomToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sessionExpires := now.Add(10 * time.Minute)
	s.mu.Lock()
	for key, value := range s.sessions {
		if !now.Before(value.expires) {
			s.deleteSessionLocked(key)
		}
	}
	if len(s.sessions) >= 64 {
		s.mu.Unlock()
		http.Error(w, "too many sessions", http.StatusTooManyRequests)
		return
	}
	expiresAt := sessionExpires.Unix()
	s.sessions[token] = session{
		csrf: csrf, expires: sessionExpires, nonces: make(map[string]time.Time),
		key:    appSessionKey(appKey, origin, input.Challenge, input.ClientNonce, token, csrf, expiresAt),
		origin: origin, sealed: make(map[string]struct{}),
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"session":     token,
		"csrf":        csrf,
		"expires_at":  expiresAt,
		"owner_proof": macB64(appKey, appOwnerLabel, origin, input.Challenge, input.ClientNonce, token, csrf, strconv.FormatInt(expiresAt, 10)),
	})
}

// refreshSecret reloads the local secret so `dragpass-keeper app
// rotate-secret` takes effect in a running owner: a changed secret drops every
// App session and pending challenge, and the old pairing key opens nothing.
func (s *Server) refreshSecret() error {
	s.mu.Lock()
	current := s.secret
	s.mu.Unlock()
	latest, err := current.Reload()
	if err != nil {
		return err
	}
	if latest.Equal(current) {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.secret = latest
	s.appKey = latest.AppPairingKey()
	s.sessions = make(map[string]session)
	s.app.DropAllChatRuntimeSessions()
	s.challenges = make(map[string]time.Time)
	s.proxy.rekey(latest.NativeProxyKey())
	s.command.rekey(latest.OperatorCommandKey())
	return nil
}

func constantTimeEqual(provided, expected string) bool {
	return expected != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func (s *Server) closeSession(w http.ResponseWriter, r *http.Request) {
	token := bearerToken(r)
	s.mu.Lock()
	s.deleteSessionLocked(token)
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// deleteSessionLocked ends a session and the chat runtime lease bound to it.
func (s *Server) deleteSessionLocked(token string) {
	delete(s.sessions, token)
	s.app.DropChatRuntimeSession(token)
}

func (s *Server) signRequest(w http.ResponseWriter, r *http.Request) {
	request, ok := s.openAppRequest(w, r)
	if !ok {
		return
	}
	defer secure.Zeroize(request.plain)
	var input requestSignature
	if err := decodeStrict(bytes.NewReader(request.plain), &input); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if err := validateRequestSignature(input, s.now()); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	token := request.token
	if !s.reserveSigningNonce(w, token, input.Nonce) {
		return
	}
	canonical := strings.Join([]string{
		"dp-req-v1", input.Method, input.Path, input.Query, input.Timestamp,
		input.Nonce, input.BodySHA256, input.AccountID, input.TokenID, input.DeviceID,
	}, "\n")
	body, _ := json.Marshal(map[string]string{"canonical_request": canonical})
	sign := func(session, action string, payload []byte) (proto.BaseResponse, error) {
		return s.handle(request.ctx, session, action, payload)
	}
	if isChatWrite(input.Method, input.Path) {
		sign = func(session, action string, payload []byte) (proto.BaseResponse, error) {
			return s.dispatch(action, payload, func(msg []byte) proto.BaseResponse {
				return s.app.HandleAppFencedChatWrite(request.ctx, session, request.epoch, request.generation, msg)
			})
		}
	}
	if !isChatWrite(input.Method, input.Path) &&
		(input.Path == "/api/v1/conversations" || strings.HasPrefix(input.Path, "/api/v1/conversations/") ||
			strings.Contains(input.Path, "/chat/") || strings.Contains(input.Path, "/mls")) {
		sign = func(session, action string, payload []byte) (proto.BaseResponse, error) {
			return s.dispatch(action, payload, func(msg []byte) proto.BaseResponse {
				return s.app.HandleAppFencedRequest(request.ctx, session, request.epoch, request.generation, true, msg)
			})
		}
	}
	response, err := sign(token, "sign_request", body)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.writeSealed(w, request, response)
}

// reserveSigningNonce records a signing nonce for the session, so one nonce
// is signed once whichever signing route asked; it answers the failure itself.
func (s *Server) reserveSigningNonce(w http.ResponseWriter, token, requestNonce string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sessions[token]
	if !ok || !s.now().Before(current.expires) {
		s.deleteSessionLocked(token)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	if _, replay := current.nonces[requestNonce]; replay {
		http.Error(w, "replayed request", http.StatusConflict)
		return false
	}
	if len(current.nonces) >= maxSessionNonces {
		http.Error(w, "session request limit reached", http.StatusTooManyRequests)
		return false
	}
	current.nonces[requestNonce] = s.now()
	for nonce, seen := range current.nonces {
		if s.now().Sub(seen) > 2*time.Minute {
			delete(current.nonces, nonce)
		}
	}
	s.sessions[token] = current
	return true
}

// signAppSessionRefresh signs the App's cookie session refresh. Keeper names
// the origin from the paired session and builds the canonical itself
// (sign_app_session_refresh), so the App supplies only the request values.
func (s *Server) signAppSessionRefresh(w http.ResponseWriter, r *http.Request) {
	request, ok := s.openAppRequest(w, r)
	if !ok {
		return
	}
	defer secure.Zeroize(request.plain)
	var input appSessionRefreshSignature
	if err := decodeStrict(bytes.NewReader(request.plain), &input); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	fields := proto.SignAppSessionRefreshRequest{
		Origin: request.session.origin, Timestamp: input.Timestamp, Nonce: input.Nonce,
		BodySHA256: input.BodySHA256, AppBinding: input.AppBinding, DeviceID: input.DeviceID,
	}
	if fields.Validate() != nil || !freshSigningTimestamp(input.Timestamp, s.now()) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if !s.reserveSigningNonce(w, request.token, input.Nonce) {
		return
	}
	body, _ := json.Marshal(fields)
	response, err := s.handle(request.ctx, request.token, proto.ActionSignAppSessionRefresh, body)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.writeSealed(w, request, response)
}

// freshSigningTimestamp is a unix-seconds timestamp within 60 s of now.
func freshSigningTimestamp(timestamp string, now time.Time) bool {
	seconds, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || strconv.FormatInt(seconds, 10) != timestamp {
		return false
	}
	delta := now.Unix() - seconds
	return delta >= -60 && delta <= 60
}

func validateRequestSignature(input requestSignature, now time.Time) error {
	method := strings.ToUpper(input.Method)
	if method != "GET" && method != "POST" && method != "PUT" && method != "PATCH" && method != "DELETE" {
		return errors.New("invalid method")
	}
	if input.Method != method || !strings.HasPrefix(input.Path, "/api/v1/") || strings.ContainsAny(input.Path, "?#%\\\r\n") || path.Clean(input.Path) != input.Path {
		return errors.New("invalid path")
	}
	query, err := url.ParseQuery(input.Query)
	if err != nil || query.Encode() != input.Query {
		return errors.New("invalid canonical query")
	}
	nonce, err := base64.RawURLEncoding.DecodeString(input.Nonce)
	if err != nil || len(nonce) < 16 || len(input.Nonce) > 128 {
		return errors.New("invalid query or nonce")
	}
	if _, err := hex.DecodeString(input.BodySHA256); err != nil || len(input.BodySHA256) != sha256.Size*2 || input.BodySHA256 != strings.ToLower(input.BodySHA256) {
		return errors.New("invalid body hash")
	}
	if !validUUID(input.AccountID) {
		return errors.New("invalid account id")
	}
	if !validUUID(input.TokenID) {
		return errors.New("invalid token id")
	}
	if len(input.DeviceID) < 8 || len(input.DeviceID) > 128 || strings.ContainsAny(input.DeviceID, "\r\n") {
		return errors.New("invalid device id")
	}
	seconds, err := strconv.ParseInt(input.Timestamp, 10, 64)
	if err != nil || strconv.FormatInt(seconds, 10) != input.Timestamp {
		return errors.New("invalid timestamp")
	}
	if delta := now.Unix() - seconds; delta < -60 || delta > 60 {
		return errors.New("stale timestamp")
	}
	return nil
}

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func validUUID(value string) bool {
	return value == strings.ToLower(value) && uuidPattern.MatchString(value)
}

// isChatWrite is a server request that changes chat: every non-GET under
// the conversations and chat API, except fetching a state permit, which
// writes nothing. Keeper signs one only for the chat runtime lease holder at
// the current epoch, so a runtime revoked by a logout or reset cannot post a
// message or a Commit even with a request it built before.
func isChatWrite(method, path string) bool {
	if method == http.MethodGet {
		return false
	}
	if strings.HasPrefix(path, "/api/v1/chat/") {
		return true
	}
	if path != "/api/v1/conversations" && !strings.HasPrefix(path, "/api/v1/conversations/") {
		return false
	}
	parts := strings.Split(path, "/")
	return !(method == http.MethodPost && len(parts) == 6 && parts[5] == "state-permit")
}

// handle runs one action as the App caller bound to session ("" for Keeper's
// own reads, which no lease-gated action accepts), presenting no chat runtime
// epoch. The payload travels as the exact bytes given. ctx is the App
// request's (appRequest.ctx).
func (s *Server) handle(ctx context.Context, session, action string, payload []byte) (proto.BaseResponse, error) {
	return s.dispatch(action, payload, func(msg []byte) proto.BaseResponse {
		return s.app.HandleAppRequest(ctx, session, "", msg)
	})
}

// handleRequest is handle for an opened App request, presenting its epoch.
func (s *Server) handleRequest(request appRequest, action string, payload []byte) (proto.BaseResponse, error) {
	return s.dispatch(action, payload, func(msg []byte) proto.BaseResponse {
		return s.app.HandleAppFencedRequest(request.ctx, request.token, request.epoch, request.generation, strings.HasPrefix(request.path, "/v1/chat/"), msg)
	})
}

// stepFunc runs one action of a route Keeper composes from several.
type stepFunc func(action string, payload []byte) (proto.BaseResponse, error)

// handleSteps runs a composed route as one unit (keystore.App.HandleAppSteps):
// no other request lands between its steps. steps reaches Keeper only through
// step; s.handle inside it would wait on the lock the steps hold.
func (s *Server) handleSteps(request appRequest, steps func(step stepFunc) (proto.BaseResponse, error)) (proto.BaseResponse, error) {
	return s.app.HandleAppSteps(request.ctx, request.token, request.epoch, func(run func([]byte) proto.BaseResponse) (proto.BaseResponse, error) {
		return steps(func(action string, payload []byte) (proto.BaseResponse, error) {
			return s.dispatch(action, payload, run)
		})
	})
}

func (s *Server) handleFencedSteps(request appRequest, epoch string, steps func(step stepFunc) (proto.BaseResponse, error)) (proto.BaseResponse, error) {
	return s.app.HandleAppFencedSteps(request.ctx, request.token, epoch, request.generation, func(run func([]byte) proto.BaseResponse) (proto.BaseResponse, error) {
		return steps(func(action string, payload []byte) (proto.BaseResponse, error) {
			return s.dispatch(action, payload, run)
		})
	})
}

func (s *Server) dispatch(action string, payload []byte, run func([]byte) proto.BaseResponse) (proto.BaseResponse, error) {
	request := struct {
		Action  string          `json:"action"`
		Payload json.RawMessage `json:"payload,omitempty"`
	}{Action: action}
	if len(payload) > 0 {
		if !json.Valid(payload) {
			return proto.BaseResponse{}, errors.New("payload is not JSON")
		}
		request.Payload = payload
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		return proto.BaseResponse{}, err
	}
	response := run(encoded)
	if s.onAction != nil {
		s.onAction(action, payload, response)
	}
	// Every payload reaching here is the caller's last use of it (the App's
	// opened bytes, a re-encoding, a composed step's request), so this one
	// exit wipes both copies of the secrets it may carry.
	secure.Zeroize(encoded)
	secure.Zeroize(payload)
	return response, nil
}

var errTrailingJSON = errors.New("trailing data after the JSON value")

// decodeStrict decodes exactly one JSON value into into, refusing unknown
// fields and anything after the value. Every App request body goes through
// it.
func decodeStrict(r io.Reader, into any) error {
	decoder := json.NewDecoder(r)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errTrailingJSON
	}
	return nil
}

func randomToken() (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(bytes), nil
}

func bearerToken(r *http.Request) string {
	value := r.Header.Get("Authorization")
	if !strings.HasPrefix(value, "Bearer ") {
		return ""
	}
	return strings.TrimPrefix(value, "Bearer ")
}

func isLoopbackRemote(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isAppFetch(r *http.Request) bool {
	site := r.Header.Get("Sec-Fetch-Site")
	return site == "same-site" || site == "cross-site"
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
