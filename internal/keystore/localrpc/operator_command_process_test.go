package localrpc

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/localsecret"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/recoverykey"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// operatorProcess is a running Keeper (the App service) signed in to the test
// account, whose keyring trusts a server key the test holds: the signature
// check, both channels, the command and its terminal are the real ones.
type operatorProcess struct {
	dir, address, keyringFile string
	env                       []string
	serverKey, accountKey     *crypto.KeyPair
	wrapped                   string
	owner                     *keeperProcess
	app                       *testAppClient
}

func startOperatorProcess(t *testing.T) *operatorProcess {
	t.Helper()
	dir, address := t.TempDir(), freeLoopbackAddress(t)
	p := &operatorProcess{dir: dir, address: address, keyringFile: filepath.Join(dir, "keyring.json")}
	var err error
	if p.serverKey, err = crypto.GenerateRSAKeyPair(); err != nil {
		t.Fatal(err)
	}
	if p.accountKey, err = crypto.GenerateRSAKeyPair(); err != nil {
		t.Fatal(err)
	}
	store := testdouble.NewMemorySecretStore()
	_, _, bindErr := keychain.SetAccountBinding(store, operatorTestAccount, "operator-alice", true)
	if err := errors.Join(bindErr, testdouble.SaveActiveAccountKeys(store, p.accountKey, operatorTestAccount),
		keychain.SaveServerPublicKeyForVersion(store, 1, p.serverKey.PublicKey)); err != nil {
		t.Fatal(err)
	}
	// The keyring file has the "service|account" keys of a snapshot.
	raw, err := json.Marshal(store.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.keyringFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	wrapKey, err := recoverykey.DeriveWrapKey([]byte(operatorTestKey), "operator-alice", recoverykey.Version)
	if err != nil {
		t.Fatal(err)
	}
	if p.wrapped, err = crypto.AESGCMEncryptBase64(rand.Reader, wrapKey, bundleOf(t, p.accountKey)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEEPER_E2E_KEYRING_FILE", p.keyringFile)
	p.owner = startAppService(t, dir, address, "KEEPER_E2E_KEYRING_FILE="+p.keyringFile)
	p.env = p.owner.cmd.Env
	p.app = &testAppClient{address: address, origin: testOrigin, pairingKey: pairingKeyOf(t, dir)}
	if err := p.app.open(); err != nil {
		t.Fatalf("%v\n%s", err, p.owner.stderr.String())
	}
	return p
}

// open hands Keeper a request of step, signed by the server key, as the App does.
func (p *operatorProcess) open(t *testing.T, challenge, step string, lifetime time.Duration) string {
	t.Helper()
	verifier, wrappedHash, body := "-", "-", map[string]any{"server_key_version": 1}
	if step == "record" {
		wrappedHash = proto.OperatorRecoveryWrappedKeyHash(p.wrapped)
		body["wrapped_keeper_b64"] = p.wrapped
	} else if err := recoverykey.WithOperatorProofKey([]byte(operatorTestKey), operatorTestAccount, func(key []byte) error {
		var err error
		verifier, err = proto.OperatorRecoveryVerifierFingerprint(base64.StdEncoding.EncodeToString(ed25519.PrivateKey(key).Public().(ed25519.PublicKey)))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token := "dragpass.operatorrecoveryproof|1|" + strings.Join([]string{
		challenge, step, "55555555-5555-4555-8555-555555555555", operatorTestAccount, operatorTestAccount,
		"33333333-3333-4333-8333-333333333333", "-", "-", "66666666-6666-4666-8666-666666666666", "https://operator.example",
		crypto.AccountKeyFingerprint([]byte(p.accountKey.PublicKey)), verifier, wrappedHash,
		strconv.FormatInt(now.Unix(), 10), strconv.FormatInt(now.Add(lifetime).Unix(), 10),
	}, "|")
	serverKey, err := crypto.ParsePrivateKey(p.serverKey.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := crypto.SignData(serverKey, token)
	if err != nil {
		t.Fatal(err)
	}
	body["challenge_token"], body["signature"] = token, base64.StdEncoding.EncodeToString(signature)
	response, err := p.app.call("/v1/operator/recovery-proof/open", body)
	if err != nil || !response.Success {
		t.Fatalf("open: %+v %v\n%s", response, err, p.owner.stderr.String())
	}
	return token
}

func (p *operatorProcess) result(t *testing.T, challenge string) map[string]any {
	t.Helper()
	response, err := p.app.call("/v1/operator/recovery-proof/result", map[string]string{"challenge_id": challenge})
	if err != nil || !response.Success {
		t.Fatalf("result: %+v %v", response, err)
	}
	return response.Data.(map[string]any)
}

// command has a time limit, so a command that waits for a key it should have
// refused to read fails its test instead of holding it.
func (p *operatorProcess) command(t *testing.T, extraEnv ...string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, builtKeeper(t), "operator", "recovery-key")
	cmd.Env = append(append([]string{}, p.env...), extraEnv...)
	return cmd
}

func verifyOperatorResult(t *testing.T, token string, data map[string]any) {
	t.Helper()
	public, err := proto.DecodeOperatorRecoveryPublicKey(data["verifier_public_key"].(string))
	if err != nil {
		t.Fatal(err)
	}
	proof, _ := base64.StdEncoding.DecodeString(data["proof"].(string))
	if data["state"] != "done" || !ed25519.Verify(public, []byte(token), proof) {
		t.Fatal("the App did not get a proof over the request")
	}
}

// checkNoTrace looks for the key in everything the processes left behind.
func (p *operatorProcess) checkNoTrace(t *testing.T, before []byte, output string) {
	t.Helper()
	plain := strings.ReplaceAll(operatorTestKey, "-", "")
	for name, text := range map[string]string{"the command's output": output, "the Keeper's log": p.owner.stderr.String()} {
		if strings.Contains(text, operatorTestKey) || strings.Contains(text, plain) {
			t.Errorf("%s carries the recovery key", name)
		}
	}
	after, err := os.ReadFile(p.keyringFile)
	if err != nil || !bytes.Equal(before, after) {
		t.Errorf("the keyring changed: %v", err)
	}
	if err := filepath.WalkDir(p.dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		if err == nil && (bytes.Contains(content, []byte(operatorTestKey)) || bytes.Contains(content, []byte(plain))) {
			t.Errorf("%s carries the recovery key", path)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func (p *operatorProcess) keyring(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(p.keyringFile)
	if err != nil || !bytes.Contains(raw, []byte(config.Service)) {
		t.Fatalf("keyring file: %v", err)
	}
	return raw
}

// A key that arrives through a pipe is refused unread, on every platform, and
// the request stays open for the terminal.
func TestOperatorCommandRefusesInputThatIsNotATerminal(t *testing.T) {
	p := startOperatorProcess(t)
	before := p.keyring(t)
	p.open(t, operatorTestChallenge, "start", 10*time.Minute)
	cmd := p.command(t)
	cmd.Stdin = strings.NewReader("yes\n" + operatorTestKey + "\n")
	output, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(output), "must run in a terminal window") {
		t.Fatalf("piped input: %v\n%s", err, output)
	}
	if data := p.result(t, operatorTestChallenge); data["state"] != "waiting" {
		t.Fatalf("state = %v", data)
	}
	p.checkNoTrace(t, before, string(output))
}

// The browser E2E has no terminal: only a keeper_e2e build reads the key from
// a file it names (e2e_release_test.go shows that a release build refuses the
// variable).
func TestE2EOperatorCommandReadsTheKeyFromTheNamedFile(t *testing.T) {
	p := startOperatorProcess(t)
	token := p.open(t, operatorTestChallenge, "record", 10*time.Minute)
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte(operatorTestKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := p.keyring(t)
	output, err := p.command(t, "KEEPER_E2E_OPERATOR_RECOVERY_KEY_FILE="+keyFile).CombinedOutput()
	if err != nil || !strings.Contains(string(output), "Confirmed.") {
		t.Fatalf("%v\n%s", err, output)
	}
	data := p.result(t, operatorTestChallenge)
	verifyOperatorResult(t, token, data)
	accountKey, err := crypto.ParsePublicKey(p.accountKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	signature, _ := base64.StdEncoding.DecodeString(data["verifier_signature"].(string))
	if err := crypto.VerifySignature(accountKey, proto.OperatorRecoveryVerifierCanonical(operatorTestChallenge, data["verifier_public_key"].(string)), signature); err != nil {
		t.Fatal(err)
	}
	p.checkNoTrace(t, before, string(output))
}

// A process that read local-rpc.key reaches the command's channel. It can read
// the open request, but it cannot record a key of its own: the running Keeper
// makes no account key signature for it.
func TestOperatorCommandChannelRecordsNoForeignKey(t *testing.T) {
	p := startOperatorProcess(t)
	p.open(t, operatorTestChallenge, "record", 10*time.Minute)
	secret, err := localsecret.Load()
	if err != nil {
		t.Fatal(err)
	}
	channel, err := DialOperatorCommand(p.address, secret)
	if err != nil {
		t.Fatal(err)
	}
	data, err := channel.Read()
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, err = channel.send(proto.OperatorCommandRequest{
		Op: proto.OperatorCommandComplete, ChallengeID: operatorTestChallenge,
		Proof:             base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte(data.ChallengeToken))),
		VerifierPublicKey: base64.StdEncoding.EncodeToString(public),
	})
	if err == nil {
		t.Error("the running Keeper accepted a key that the account's recovery key does not give")
	}
	if got := p.result(t, operatorTestChallenge); got["state"] != "waiting" || got["verifier_signature"] != nil {
		t.Errorf("state = %v, signed = %v", got["state"], got["verifier_signature"] != nil)
	}
}

// A KNOWN LIMIT, not a goal (docs/protocol.md, "Operator command channel"):
// the recovery key re-issue gives whoever holds the local secret, like any
// paired App, the account key under a recovery key of its own choosing, and
// with that key it can record a verifier of its own. A change that closes this
// has to change this test and the document together. Since lv289 the same
// bundle also holds the account's encryption key.
func TestKnownLimitLocalSecretHolderRecordsItsOwnVerifierThroughTheReissue(t *testing.T) {
	p := startOperatorProcess(t)
	token := p.open(t, operatorTestChallenge, "record", 10*time.Minute)
	secret, err := localsecret.Load()
	if err != nil {
		t.Fatal(err)
	}
	app := &testAppClient{address: p.address, origin: testOrigin, pairingKey: secret.AppPairingKey()}
	if err := app.open(); err != nil {
		t.Fatal(err)
	}
	const chosen = "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ"
	response, err := app.call("/v1/auth/recovery-key/reissue-prepare", map[string]string{"alias": "operator-alice", "recovery_key": chosen})
	if err != nil || !response.Success {
		t.Fatalf("reissue-prepare: %+v %v", response, err)
	}
	wrapKey, err := recoverykey.DeriveWrapKey([]byte(chosen), "operator-alice", recoverykey.Version)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := crypto.AESGCMDecryptBase64(wrapKey, response.Data.(map[string]any)["recovery_wrapped_keeper"].(string))
	if err != nil {
		t.Fatal(err)
	}
	signingKeyPEM, _, err := recoverykey.ParseBundle(opened)
	if err != nil {
		t.Fatal(err)
	}
	accountKey, err := crypto.AccountSigningKey.ParsePrivate(string(signingKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier := base64.StdEncoding.EncodeToString(public)
	signature, err := crypto.SignData(accountKey, proto.OperatorRecoveryVerifierCanonical(operatorTestChallenge, verifier))
	if err != nil {
		t.Fatal(err)
	}
	channel, err := DialOperatorCommand(p.address, secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := channel.Complete(operatorTestChallenge, base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte(token))),
		verifier, base64.StdEncoding.EncodeToString(signature)); err != nil {
		t.Fatalf("the limit no longer holds; update docs/protocol.md too: %v", err)
	}
	if got := p.result(t, operatorTestChallenge); got["state"] != "done" || got["verifier_public_key"] != verifier {
		t.Fatalf("state = %v", got["state"])
	}
}
