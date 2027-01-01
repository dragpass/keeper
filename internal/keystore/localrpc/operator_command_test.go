package localrpc

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/localsecret"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/recoverykey"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

const (
	operatorTestAccount   = "11111111-1111-4111-8111-111111111111"
	operatorTestChallenge = "77777777-7777-4777-8777-777777777777"
	operatorTestKey       = "TEST-KEYT-ESTK-EYTE-STKE-Y234"
)

type operatorFixture struct {
	server  *Server
	secret  localsecret.Secret
	address string
	token   string
	public  string
	proof   string
}

// newOperatorFixture serves a signed-in Keeper on a real loopback port and
// prepares one valid "start" request with the proof over it.
func newOperatorFixture(t *testing.T) *operatorFixture {
	t.Helper()
	store := testdouble.NewMemorySecretStore()
	pair, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(keychain.SavePrivateKey(store, pair.PrivateKey), keychain.SavePublicKey(store, pair.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := keychain.SetAccountBinding(store, operatorTestAccount, "alice", true); err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return time.Unix(1_800_000_010, 0) }
	secret := testSecret(t)
	app := keystore.NewApp(keystore.Deps{Store: store, Clock: now, ServerKeyVerifier: testdouble.AlwaysOKVerifier{}})
	server, err := New(app, []string{testOrigin, NativeExtensionOrigin}, secret)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	f := &operatorFixture{server: server, secret: secret, address: listener.Addr().String()}
	server.host = f.address
	go func() { _ = server.ServeListener(ctx, listener) }()

	if err := recoverykey.WithOperatorProofKey([]byte(operatorTestKey), operatorTestAccount, func(key []byte) error {
		f.public = base64.StdEncoding.EncodeToString(ed25519.PrivateKey(key).Public().(ed25519.PublicKey))
		fingerprint, err := proto.OperatorRecoveryVerifierFingerprint(f.public)
		f.token = "dragpass.operatorrecoveryproof|1|" + strings.Join([]string{
			operatorTestChallenge, "start", "55555555-5555-4555-8555-555555555555", operatorTestAccount, operatorTestAccount,
			"33333333-3333-4333-8333-333333333333", "-", "-", "66666666-6666-4666-8666-666666666666",
			"https://operator.example", crypto.AccountKeyFingerprint([]byte(pair.PublicKey)), fingerprint, "-",
			"1800000000", "1800000600",
		}, "|")
		f.proof = base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(f.token)))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *operatorFixture) app(t *testing.T) *testAppClient {
	t.Helper()
	client := &testAppClient{address: f.address, origin: testOrigin, pairingKey: f.secret.AppPairingKey()}
	if err := client.open(); err != nil {
		t.Fatal(err)
	}
	return client
}

func (f *operatorFixture) openRequest(t *testing.T, client *testAppClient) {
	t.Helper()
	response, err := client.call("/v1/operator/recovery-proof/open", map[string]any{"challenge_token": f.token, "signature": "sig"})
	if err != nil || !response.Success {
		t.Fatalf("open: %+v %v", response, err)
	}
}

// App, owner and command, each over the channel it really uses.
func TestOperatorRecoveryProofTravelsFromTheAppToTheCommandAndBack(t *testing.T) {
	f := newOperatorFixture(t)
	app := f.app(t)
	command, err := DialOperatorCommand(f.address, f.secret)
	if err != nil {
		t.Fatal(err)
	}
	var refusal *OperatorCommandError
	if _, err := command.Read(); !errors.As(err, &refusal) || refusal.Code != "not_found" {
		t.Fatalf("read with nothing open: %v", err)
	}
	f.openRequest(t, app)
	data, err := command.Read()
	if err != nil || data.ChallengeToken != f.token {
		t.Fatalf("read: %+v %v", data, err)
	}
	if err := command.Complete(operatorTestChallenge, f.proof, f.public, ""); err != nil {
		t.Fatal(err)
	}
	result, err := app.call("/v1/operator/recovery-proof/result", map[string]string{"challenge_id": operatorTestChallenge})
	if err != nil || !result.Success {
		t.Fatalf("result: %+v %v", result, err)
	}
	got := result.Data.(map[string]any)
	if len(got) != 3 || got["state"] != "done" || got["proof"] != f.proof || got["verifier_public_key"] != f.public {
		t.Fatalf("result data = %v", got)
	}
	again, err := app.call("/v1/operator/recovery-proof/result", map[string]string{"challenge_id": operatorTestChallenge})
	if err != nil || again.Success || again.ErrorCode != "not_found" {
		t.Fatalf("second result: %+v %v", again, err)
	}
}

func TestOperatorCommandCancelReachesTheApp(t *testing.T) {
	f := newOperatorFixture(t)
	app := f.app(t)
	f.openRequest(t, app)
	command, err := DialOperatorCommand(f.address, f.secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Cancel(operatorTestChallenge); err != nil {
		t.Fatal(err)
	}
	result, err := app.call("/v1/operator/recovery-proof/result", map[string]string{"challenge_id": operatorTestChallenge})
	if err != nil || !result.Success || result.Data.(map[string]any)["state"] != "cancelled" {
		t.Fatalf("result: %+v %v", result, err)
	}
}

func TestOperatorRecoveryProofRoutesDecodeStrictly(t *testing.T) {
	f := newOperatorFixture(t)
	app := f.app(t)
	for path, body := range map[string]map[string]string{
		"/v1/operator/recovery-proof/open":   {"challenge_token": f.token, "signature": "sig", "recovery_key": "x"},
		"/v1/operator/recovery-proof/result": {"challenge_id": operatorTestChallenge, "account_id": "x"},
	} {
		if _, err := app.call(path, body); err == nil || !strings.Contains(err.Error(), "400") {
			t.Errorf("%s with an unknown field: %v", path, err)
		}
	}
}

// The command channel opens only with its own key: neither the pairing key a
// browser holds nor the key of a proxying Native Messaging host reads or
// answers a request, and the command's key forwards no native frame.
func TestOperatorCommandChannelHasItsOwnKey(t *testing.T) {
	f := newOperatorFixture(t)
	f.openRequest(t, f.app(t))
	keys := [][]byte{f.secret.AppPairingKey(), f.secret.NativeProxyKey(), f.secret.OperatorCommandKey()}
	for i := range keys {
		for j := range keys[:i] {
			if bytes.Equal(keys[i], keys[j]) {
				t.Fatal("two local channels share a key")
			}
		}
	}
	for _, key := range keys[:2] {
		intruder := &NativeProxy{address: f.address, channel: operatorCommandChannel, key: key, now: f.server.now}
		if err := intruder.prove(); !errors.Is(err, errOwnerUnproven) {
			t.Fatalf("the owner proved itself under another channel's key: %v", err)
		}
		intruder.instance = f.server.command.instance
		if _, err := intruder.Forward([]byte(`{"op":"read"}`)); err == nil {
			t.Fatal("another channel's key read the request")
		}
	}
	crossed := &NativeProxy{address: f.address, key: f.secret.OperatorCommandKey(), now: f.server.now, instance: f.server.proxy.instance}
	if _, err := crossed.Forward([]byte(`{"action":"ping"}`)); err == nil {
		t.Fatal("the command's key forwarded a native frame")
	}
	response, _ := rawLocalCall(t, f.address, http.MethodPost, "/v1/operator-command/message", `{"op":"read"}`, browserHeaders(NativeExtensionOrigin), "")
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("an unsealed command message = %d", response.StatusCode)
	}
}

func TestOperatorCommandFailsWithoutAProvenKeeper(t *testing.T) {
	f := newOperatorFixture(t)
	if _, err := DialOperatorCommand(freeLoopbackAddress(t), f.secret); err == nil {
		t.Fatal("dialed an address nothing listens on")
	}
	t.Setenv(localsecret.DirEnvVar, t.TempDir())
	other, err := localsecret.LoadOrCreate()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DialOperatorCommand(f.address, other); err == nil {
		t.Fatal("a Keeper with another local secret was accepted")
	}
}

func TestOperatorCommandFollowsARotatedLocalSecret(t *testing.T) {
	f := newOperatorFixture(t)
	rotated, err := localsecret.Rotate()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.server.refreshSecret(); err != nil {
		t.Fatal(err)
	}
	if _, err := DialOperatorCommand(f.address, f.secret); err == nil {
		t.Fatal("the old secret still opens the command channel")
	}
	if _, err := DialOperatorCommand(f.address, rotated); err != nil {
		t.Fatal(err)
	}
}

func TestOperatorCommandMessagesAreStrict(t *testing.T) {
	f := newOperatorFixture(t)
	for _, message := range []string{"", "{", `{"op":"read","recovery_key":"x"}`, `{"op":"read"}{}`} {
		response := f.server.app.HandleOperatorCommand(context.Background(), []byte(message))
		if raw, _ := json.Marshal(response); response.Success || response.ErrorCode != "validation_error" {
			t.Errorf("%q: %s", message, raw)
		}
	}
}
