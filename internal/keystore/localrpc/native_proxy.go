package localrpc

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"syscall"
	"time"

	"github.com/dragpass/keeper/internal/keystore/dispatch"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/localsecret"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// nativeProxyTimeout is how long a proxy waits for the owner's answer to an
// ordinary request.
var nativeProxyTimeout = 10 * time.Second

// nativeProxyActionWaits are the longer waits of the two credential sinks:
// their own timeout (HTTP 30 s, exec 60 s) plus a margin, so the proxy and the
// owner never give up on a request the sink is still running.
var nativeProxyActionWaits = map[string]time.Duration{
	proto.ActionCredentialHTTPRequest: 35 * time.Second,
	proto.ActionCredentialExecRequest: 65 * time.Second,
}

const nativeProxyChannel = "/v1/native-proxy"

const nativeOwnerWait = 5 * time.Second

// NativeRole is what a Chrome-launched Keeper does after looking at the
// shared loopback address.
type NativeRole int

const (
	// RoleOwner holds the address and serves the App and other hosts.
	RoleOwner NativeRole = iota
	// RoleProxy forwards its Native Messaging traffic to a proven owner.
	RoleProxy
	// RoleStandalone serves its own stdio only. Chosen when the address is held
	// by something that cannot prove the local secret (another OS user's
	// Keeper, an older protocol, a port squatter): nothing is sent to it.
	RoleStandalone
)

var errOwnerUnproven = errors.New("local listener did not prove the Keeper local secret")

// errOwnerUnreachable: the owner's address refused the connection, so
// nothing listens there and the request was never sent. A proxy that sees
// it runs the owner choice again (lv210): the owner it proved at start is
// gone. A connection that failed another way (a reset from a full accept
// queue, a timeout) can come from an owner that is alive, and is not this.
var errOwnerUnreachable = errors.New("local Keeper owner could not be reached; the request was not sent")

// ErrOwnerOutcomeUnknown — the owner received the request and no valid
// answer came back: it may have run it.
var ErrOwnerOutcomeUnknown = errors.New("local Keeper owner may have run the request; no answer came back")

func AcquireNativeOwner(address string, secret localsecret.Secret) (NativeRole, net.Listener, *NativeProxy, error) {
	role, listener, proxy, err := acquireNativeOwnerAt(address, secret.NativeProxyKey(), nativeOwnerWait)
	if proxy != nil {
		proxy.reload = func() ([]byte, error) {
			latest, err := secret.Reload()
			if err != nil {
				return nil, err
			}
			return latest.NativeProxyKey(), nil
		}
	}
	return role, listener, proxy, err
}

func AcquireAppServiceOwner(ctx context.Context, address string) (net.Listener, error) {
	return acquireAppServiceOwnerAt(ctx, address, 30*time.Second)
}

func acquireAppServiceOwnerAt(ctx context.Context, address string, wait time.Duration) (net.Listener, error) {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		listener, err := net.Listen("tcp4", address)
		if err == nil {
			return listener, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline.C:
			return nil, errors.New("timed out waiting for the Native Messaging Keeper owner")
		case <-ticker.C:
		}
	}
}

func acquireNativeOwnerAt(address string, proxyKey []byte, wait time.Duration) (NativeRole, net.Listener, *NativeProxy, error) {
	listener, err := net.Listen("tcp4", address)
	if err == nil {
		return RoleOwner, listener, nil, nil
	}
	proxy := &NativeProxy{address: address, key: proxyKey, now: time.Now}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		probeErr := proxy.prove()
		if probeErr == nil {
			return RoleProxy, nil, proxy, nil
		}
		if errors.Is(probeErr, errOwnerUnproven) {
			return RoleStandalone, nil, nil, nil
		}
		if errors.Is(probeErr, syscall.ECONNREFUSED) {
			if listener, err := net.Listen("tcp4", address); err == nil {
				return RoleOwner, listener, nil, nil
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return RoleStandalone, nil, nil, nil
}

// NativeProxy forwards Native Messaging requests to one proven owner
// instance over the sealed channel.
type NativeProxy struct {
	address string
	// channel is the path of the sealed channel; "" is the native proxy's.
	channel  string
	key      []byte
	instance string
	now      func() time.Time
	// reload reads the proxy key again after the owner refused a request,
	// which is what a rotated secret looks like from here. Nil in tests.
	reload func() ([]byte, error)
}

func (p *NativeProxy) path(endpoint string) string {
	if p.channel == "" {
		return nativeProxyChannel + endpoint
	}
	return p.channel + endpoint
}

// prove runs the health challenge and records the owner instance the sealed
// requests are addressed to.
func (p *NativeProxy) prove() error {
	challengeBytes := make([]byte, 16)
	if _, err := rand.Read(challengeBytes); err != nil {
		return err
	}
	challenge := base64.RawURLEncoding.EncodeToString(challengeBytes)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	request, err := nativeProxyRequest(ctx, p.address, http.MethodGet, p.path("/health?challenge="+challenge), nil)
	if err != nil {
		return err
	}
	response, err := nativeProxyClient(500 * time.Millisecond).Do(request)
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			return syscall.ECONNREFUSED
		}
		return errors.New("local Keeper owner did not answer its health check")
	}
	defer response.Body.Close()
	var health struct {
		ProtocolVersion int    `json:"protocol_version"`
		Instance        string `json:"instance"`
		Proof           string `json:"proof"`
	}
	if response.StatusCode != http.StatusOK ||
		json.NewDecoder(io.LimitReader(response.Body, 2048)).Decode(&health) != nil ||
		health.ProtocolVersion != nativeProxyProtocolVersion || health.Instance == "" ||
		!equalMAC(healthProof(p.key, challenge, health.Instance), health.Proof) {
		return errOwnerUnproven
	}
	p.instance = health.Instance
	return nil
}

// Forward sends one request. A 409 means the owner restarted and refused the
// request before running it, so re-proving and retrying once is safe.
func (p *NativeProxy) Forward(message []byte) (proto.BaseResponse, error) {
	if len(message) == 0 || len(message) > int(dispatch.MaxMessageSize) {
		return proto.BaseResponse{}, errors.New("native message size is invalid")
	}
	result, err := p.forwardOnce(message)
	if errors.Is(err, errProxyForbidden) && p.reloadKey() {
		err = errStaleProxyInstance
	}
	if errors.Is(err, errStaleProxyInstance) {
		if proveErr := p.prove(); proveErr != nil {
			return proto.BaseResponse{}, errors.New("local Keeper owner could not be proven again")
		}
		result, err = p.forwardOnce(message)
	}
	return result, err
}

// reloadKey reports whether the key on disk differs from the one in use, and
// switches to it. A refused request was never run, so retrying is safe.
func (p *NativeProxy) reloadKey() bool {
	if p.reload == nil {
		return false
	}
	key, err := p.reload()
	if err != nil || bytes.Equal(key, p.key) {
		return false
	}
	p.key = key
	return true
}

func (p *NativeProxy) forwardOnce(message []byte) (proto.BaseResponse, error) {
	sealed, requestNonce, err := sealProxyRequest(p.key, p.instance, p.now(), message)
	if err != nil {
		return proto.BaseResponse{}, errors.New("native message could not be sealed")
	}
	wait := nativeProxyWait(message)
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	request, err := nativeProxyRequest(ctx, p.address, http.MethodPost, p.path("/message"), bytes.NewReader(sealed))
	if err != nil {
		return proto.BaseResponse{}, errors.New("native message could not be prepared")
	}
	request.Header.Set("Content-Type", "application/json")
	// Once the request is written, the owner may run it whatever happens to
	// the answer. Failures from then on are an unknown outcome, not a refusal.
	var written bool
	request = request.WithContext(httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{
		WroteRequest: func(info httptrace.WroteRequestInfo) { written = info.Err == nil },
	}))
	afterWrite := func(message string) error {
		if written {
			return fmt.Errorf("%s: %w", message, ErrOwnerOutcomeUnknown)
		}
		return errors.New(message)
	}
	response, err := nativeProxyClient(wait).Do(request)
	if err != nil {
		if !written && isConnectionRefused(err) {
			return proto.BaseResponse{}, errOwnerUnreachable
		}
		return proto.BaseResponse{}, afterWrite("local Keeper owner did not complete the request")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusConflict {
		return proto.BaseResponse{}, errStaleProxyInstance
	}
	if response.StatusCode == http.StatusForbidden {
		return proto.BaseResponse{}, errProxyForbidden
	}
	if response.StatusCode != http.StatusOK {
		return proto.BaseResponse{}, fmt.Errorf("local Keeper owner rejected the request (%d)", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, sealedLimit()+1))
	if err != nil || int64(len(body)) > sealedLimit() {
		return proto.BaseResponse{}, afterWrite("local Keeper owner returned an invalid response")
	}
	plain, err := openProxyResponse(p.key, p.instance, requestNonce, body)
	if err != nil {
		return proto.BaseResponse{}, afterWrite("local Keeper owner returned an unauthenticated response")
	}
	var result proto.BaseResponse
	if err := json.Unmarshal(plain, &result); err != nil {
		return proto.BaseResponse{}, afterWrite("local Keeper owner returned malformed response data")
	}
	return result, nil
}

// ownerRefuses reports whether the owner's address refuses connections,
// which is what a forward meets when the owner has exited (lv210 O6).
//
// Only a refusal counts, as for a forward: an address that accepts, resets
// or does not answer in time may be a live owner, and the choice must not
// be run beside one. The connection carries nothing and is closed at once.
func (p *NativeProxy) ownerRefuses() bool {
	conn, err := net.DialTimeout("tcp4", p.address, nativeOwnerProbeTimeout())
	if err != nil {
		return isConnectionRefused(err)
	}
	_ = conn.Close()
	return false
}

// reacquire runs the owner choice again for a proxy whose owner is gone
// (lv210), with the rule of a starting host: take the address when it is
// free (RoleOwner), else prove whoever holds it and proxy to that owner
// (RoleProxy, the proxy is then addressed to it), else serve alone when the
// holder answered without proving the local secret (RoleStandalone).
//
// decided is false when the holder neither proved nor failed the proof
// within wait: it may be the proven owner, busy or still starting. A host
// that started would run alone then; a host that already proxies must not,
// since it would hold state of its own beside a live owner for the rest of
// its life. It stays a proxy and looks again at its next frame.
func (p *NativeProxy) reacquire(wait time.Duration) (role NativeRole, listener net.Listener, decided bool) {
	deadline := time.Now().Add(wait)
	for {
		if listener, err := net.Listen("tcp4", p.address); err == nil {
			return RoleOwner, listener, true
		}
		err := p.prove()
		if err == nil {
			return RoleProxy, nil, true
		}
		if errors.Is(err, errOwnerUnproven) {
			return RoleStandalone, nil, true
		}
		if !time.Now().Before(deadline) {
			return RoleProxy, nil, false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// sealedLimit bounds a sealed envelope: base64 growth plus JSON framing.
func sealedLimit() int64 {
	return int64(dispatch.MaxMessageSize)*4/3 + 1024
}

func nativeProxyRequest(ctx context.Context, address, method, path string, body io.Reader) (*http.Request, error) {
	request, err := http.NewRequestWithContext(ctx, method, "http://"+address+path, body)
	if err != nil {
		return nil, err
	}
	request.Host = address
	request.Header.Set("Origin", NativeExtensionOrigin)
	request.Header.Set("Sec-Fetch-Site", "cross-site")
	request.Header.Set("X-DragPass-Local-RPC", "1")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	return request, nil
}

func nativeProxyClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout:   timeout,
				KeepAlive: 30 * time.Second,
			}).DialContext,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// nativeProxyWait is how long the proxy and the owner keep a request open: the
// sink's wait for the two credential sinks, the ordinary wait otherwise.
func nativeProxyWait(message []byte) time.Duration {
	var envelope struct {
		Action string `json:"action"`
	}
	if json.Unmarshal(message, &envelope) == nil {
		if wait, ok := nativeProxyActionWaits[envelope.Action]; ok {
			return wait
		}
	}
	return nativeProxyTimeout
}

// NativeProxyFailureResponse is what a proxying Keeper answers its own client
// when Forward failed. A credential sink request the owner may have run is
// answered as an unknown outcome under its request id, the same answer the
// sink gives when its own transport fails after sending: the caller must not
// treat it as a failure it can retry.
func NativeProxyFailureResponse(message []byte, err error) proto.BaseResponse {
	failed := proto.BaseResponse{Success: false, Error: "Keeper owner request failed"}
	unreachable := errors.Is(err, errOwnerUnreachable)
	if !unreachable && !errors.Is(err, ErrOwnerOutcomeUnknown) {
		return failed
	}
	var envelope struct {
		Action    string `json:"action"`
		RequestID string `json:"request_id"`
	}
	if json.Unmarshal(message, &envelope) != nil {
		return failed
	}
	if unreachable {
		// No owner was reached and the frame was sent to none (lv210): its
		// own code lets a client wait for an owner instead of going on as
		// if Keeper had refused.
		failed.RequestID = envelope.RequestID
		failed.ErrorCode = string(errs.ErrCodeOwnerUnavailable)
		return failed
	}
	switch envelope.Action {
	case proto.ActionCredentialHTTPRequest, proto.ActionCredentialExecRequest:
		return proto.BaseResponse{
			Success:   false,
			RequestID: envelope.RequestID,
			Error:     "the Keeper owner may have run the request; the outcome is unknown",
			ErrorCode: string(errs.ErrCodeCredentialOutcomeUnknown),
		}
	}
	return failed
}
