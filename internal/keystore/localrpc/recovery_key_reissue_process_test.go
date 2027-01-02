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
	"strings"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/localsecret"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/recoverykey"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

const (
	reissueTestPassword  = "correct horse battery staple"
	reissueTestNewKey    = "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ"
	reissueTestChallenge = "88888888-8888-4888-8888-888888888888"
)

// reissueProcess is an operatorProcess whose device also holds the personal
// DEK, as a sign-in leaves it there.
type reissueProcess struct {
	*operatorProcess
	secret       localsecret.Secret
	encryptedDEK string
}

func startReissueProcess(t *testing.T) *reissueProcess {
	t.Helper()
	p := &reissueProcess{operatorProcess: startOperatorProcess(t)}
	secret, err := localsecret.Load()
	if err != nil {
		t.Fatal(err)
	}
	p.secret = secret
	native := &NativeProxy{address: p.address, key: secret.NativeProxyKey(), now: time.Now}
	if err := native.prove(); err != nil {
		t.Fatal(err)
	}
	if response, err := native.Forward([]byte(`{"action":"device_key_ensure"}`)); err != nil || !response.Success {
		t.Fatalf("device key: %+v %v", response, err)
	}
	// What the account's signup or recovery left here.
	dek := bytes.Repeat([]byte{0x22}, 32)
	p.editKeyring(t, func(store keychain.SecretStore) error {
		return testdouble.SavePersonalDEKCommitment(store, operatorTestAccount, dek)
	})
	p.encryptedDEK = passwordWrap(t, reissueTestPassword, dek)
	// The stored bundle names the same DEK, as every bundle of the account does.
	bundle, err := recoverykey.BuildBundle([]byte(p.accountKey.PrivateKey), []byte(encryptionOf(p.accountKey.PublicKey).PrivateKey),
		keychain.PersonalDEKCommitment(operatorTestAccount, dek))
	if err != nil {
		t.Fatal(err)
	}
	wrapKey, err := recoverykey.DeriveWrapKey([]byte(operatorTestKey), "operator-alice", recoverykey.Version)
	if err != nil {
		t.Fatal(err)
	}
	if p.wrapped, err = crypto.AESGCMEncryptBase64(rand.Reader, wrapKey, bundle); err != nil {
		t.Fatal(err)
	}
	p.call(t, "/v1/auth/login/restore-device-master", map[string]any{"password": reissueTestPassword, "encrypted_dek_b64": p.encryptedDEK})
	return p
}

// editKeyring writes items to the keyring file, which the running Keeper reads
// at every access.
func (p *reissueProcess) editKeyring(t *testing.T, edit func(keychain.SecretStore) error) {
	t.Helper()
	store := testdouble.NewMemorySecretStore()
	if err := edit(store); err != nil {
		t.Fatal(err)
	}
	entries := map[string]string{}
	if err := json.Unmarshal(p.keyring(t), &entries); err != nil {
		t.Fatal(err)
	}
	for item, value := range store.Snapshot() {
		entries[item] = value
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.keyringFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (p *reissueProcess) call(t *testing.T, path string, body any) map[string]any {
	t.Helper()
	response, err := p.app.call(path, body)
	if err != nil || !response.Success {
		t.Fatalf("%s: %+v %v\n%s", path, response, err, p.owner.stderr.String())
	}
	data, _ := response.Data.(map[string]any)
	return data
}

func (p *reissueProcess) refused(t *testing.T, path string, body any, code string) {
	t.Helper()
	response, err := p.app.call(path, body)
	if err != nil || response.Success || response.ErrorCode != code || response.Data != nil {
		t.Errorf("%s: %+v %v, want %s", path, response, err, code)
	}
}

// signed is what the server answers to a challenge request: a token and its
// signature.
func (p *reissueProcess) signed(t *testing.T, challenge, encryptedDEK string) map[string]any {
	t.Helper()
	token := reissueToken(t, challenge, p.accountKey.PublicKey, operatorTestAccount, p.wrapped, encryptedDEK, time.Now())
	serverKey, err := crypto.ParsePrivateKey(p.serverKey.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := crypto.SignData(serverKey, token)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"challenge_token": token, "signature": base64.StdEncoding.EncodeToString(signature), "server_key_version": 1}
}

func with(body map[string]any, extra map[string]any) map[string]any {
	all := map[string]any{}
	for _, part := range []map[string]any{body, extra} {
		for name, value := range part {
			all[name] = value
		}
	}
	return all
}

func (p *reissueProcess) openConfirmation(t *testing.T) map[string]any {
	t.Helper()
	request := p.signed(t, reissueTestChallenge, p.encryptedDEK)
	p.call(t, "/v1/auth/recovery-key/confirmation/open", with(request, map[string]any{"encrypted_dek_b64": p.encryptedDEK}))
	return request
}

func (p *reissueProcess) wantState(t *testing.T, state string) {
	t.Helper()
	if data := p.call(t, "/v1/auth/recovery-key/confirmation/result", map[string]string{"challenge_id": reissueTestChallenge}); data["state"] != state {
		t.Fatalf("state = %v, want %s", data["state"], state)
	}
}

// openReissued returns the account signing key out of a re-issue's answer.
func (p *reissueProcess) openReissued(t *testing.T, data map[string]any) *crypto.SigningPrivateKey {
	t.Helper()
	wrapKey, err := recoverykey.DeriveWrapKey([]byte(reissueTestNewKey), "operator-alice", recoverykey.Version)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := crypto.AESGCMDecryptBase64(wrapKey, data["recovery_wrapped_keeper"].(string))
	if err != nil {
		t.Fatal(err)
	}
	signing, encryption, commitment, err := recoverykey.ParseBundle(opened)
	if err != nil || commitment != keychain.PersonalDEKCommitment(operatorTestAccount, bytes.Repeat([]byte{0x22}, 32)) || string(signing) != p.accountKey.PrivateKey || string(encryption) != encryptionOf(p.accountKey.PublicKey).PrivateKey {
		t.Fatal("the new bundle does not hold the account's keys")
	}
	accountKey, err := crypto.AccountSigningKey.ParsePrivate(p.accountKey.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return accountKey
}

func (p *reissueProcess) accountCommand(t *testing.T, extraEnv ...string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, builtKeeper(t), "account", "replace-recovery-key")
	cmd.Env = append(append([]string{}, p.env...), extraEnv...)
	return cmd
}

// checkNoSecretLeft looks for the password and the keys in the output, the
// log and every file under the process's directory.
func (p *reissueProcess) checkNoSecretLeft(t *testing.T, before []byte, output string) {
	t.Helper()
	p.checkNoTrace(t, before, output)
	secrets := []string{reissueTestPassword, reissueTestNewKey, strings.ReplaceAll(reissueTestNewKey, "-", "")}
	for i, secret := range secrets {
		if strings.Contains(output, secret) || strings.Contains(p.owner.stderr.String(), secret) {
			t.Errorf("the output or the log carries secret %d", i)
		}
	}
	if err := filepath.WalkDir(p.dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		for i, secret := range secrets {
			if bytes.Contains(content, []byte(secret)) {
				t.Errorf("%s carries secret %d", path, i)
			}
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReissueWithTheCurrentRecoveryKeyInARunningKeeper(t *testing.T) {
	p := startReissueProcess(t)
	before := p.keyring(t)
	data := p.call(t, "/v1/auth/recovery-key/reissue-prepare", with(p.signed(t, reissueTestChallenge, ""), map[string]any{
		"current_recovery_key": operatorTestKey, "wrapped_keeper_b64": p.wrapped, "new_recovery_key": reissueTestNewKey,
	}))
	p.openReissued(t, data)
	seed, _, err := recoverykey.Derive([]byte(operatorTestKey), "operator-alice", recoverykey.Version)
	if err != nil || data["current_recovery_auth_seed"] != seed {
		t.Fatalf("current_recovery_auth_seed is not the typed key's (%v)", err)
	}
	p.checkNoSecretLeft(t, before, "")
}

// A process that read local-rpc.key reaches the App channel and the command's
// channel. Without the current recovery key and without the password it gets
// the account keys from neither, whatever request of the server it holds, and
// so it records no operator verifier of its own (docs/protocol.md, "Operator
// command channel").
func TestLocalSecretHolderGetsNoAccountKeyThroughTheReissue(t *testing.T) {
	p := startReissueProcess(t)
	before := p.keyring(t)
	p.open(t, operatorTestChallenge, "record", 10*time.Minute)
	p.app = &testAppClient{address: p.address, origin: testOrigin, pairingKey: p.secret.AppPairingKey()}
	if err := p.app.open(); err != nil {
		t.Fatal(err)
	}
	const prepare = "/v1/auth/recovery-key/reissue-prepare"
	if response, err := p.app.call(prepare, map[string]string{"alias": "operator-alice", "recovery_key": reissueTestNewKey}); err == nil {
		t.Fatalf("a re-issue without a request: %+v", response)
	}
	chosen := map[string]any{"new_recovery_key": reissueTestNewKey}
	withKey := p.signed(t, reissueTestChallenge, "")
	p.refused(t, prepare, with(with(withKey, chosen), map[string]any{"current_recovery_key": reissueTestNewKey, "wrapped_keeper_b64": p.wrapped}), "recovery_key_mismatch")

	// A bundle around keys of its own, for which the server signed nothing.
	own, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ownBundle := wrappedBundleOf(t, own, reissueTestNewKey, "operator-alice")
	p.refused(t, prepare, with(with(withKey, chosen), map[string]any{"current_recovery_key": reissueTestNewKey, "wrapped_keeper_b64": ownBundle}), "validation_error")
	forged := with(withKey, map[string]any{"challenge_token": reissueToken(t, reissueTestChallenge, p.accountKey.PublicKey, operatorTestAccount, ownBundle, "", time.Now())})
	p.refused(t, prepare, with(with(forged, chosen), map[string]any{"current_recovery_key": reissueTestNewKey, "wrapped_keeper_b64": ownBundle}), "crypto_failure")

	withPassword := p.openConfirmation(t)
	p.refused(t, prepare, with(withPassword, chosen), "not_found")
	channel, err := DialOperatorCommand(p.address, p.secret)
	if err != nil {
		t.Fatal(err)
	}
	for left := 4; left >= 0; left-- {
		if data, err := channel.ConfirmReissue(reissueTestChallenge, []byte("a guess")); err != nil || data.Confirmed || data.TriesLeft != left {
			t.Fatalf("a guess: %+v %v", data, err)
		}
	}
	var refusal *OperatorCommandError
	if _, err := channel.ConfirmReissue(reissueTestChallenge, []byte(reissueTestPassword)); !errors.As(err, &refusal) || refusal.Code != "not_found" {
		t.Fatalf("a sixth try: %v", err)
	}
	p.refused(t, prepare, with(withPassword, chosen), "not_found")
	if got := p.result(t, operatorTestChallenge); got["state"] != "waiting" {
		t.Fatalf("state = %v", got["state"])
	}
	p.checkNoSecretLeft(t, before, "")
}

// The same attacker brings a password of its own: it stores a wrap of a DEK it
// made on the server, which takes any wrap from a session and signs a request
// for it once the wrap is old enough, and tries to make that DEK this
// device's.
func TestLocalSecretHolderCannotBringItsOwnPassword(t *testing.T) {
	p := startReissueProcess(t)
	before := p.keyring(t)
	const password = "a password of the attacker"
	ownDEK := bytes.Repeat([]byte{0x66}, 32)
	ownWrap := passwordWrap(t, password, ownDEK)
	p.refused(t, "/v1/auth/login/restore-device-master", map[string]any{"password": password, "encrypted_dek_b64": ownWrap}, "crypto_failure")
	p.refused(t, "/v1/auth/password/rewrap", map[string]any{"password": password, "encrypted_dek_b64": ownWrap, "new_password": "another of its passwords"}, "crypto_failure")

	request := p.signed(t, reissueTestChallenge, ownWrap)
	p.call(t, "/v1/auth/recovery-key/confirmation/open", with(request, map[string]any{"encrypted_dek_b64": ownWrap}))
	channel, err := DialOperatorCommand(p.address, p.secret)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := channel.ConfirmReissue(reissueTestChallenge, []byte(password)); err != nil || data.Confirmed {
		t.Errorf("its own password: %+v %v", data, err)
	}
	p.refused(t, "/v1/auth/recovery-key/reissue-prepare", with(request, map[string]any{"new_recovery_key": reissueTestNewKey}), "not_found")
	p.checkNoSecretLeft(t, before, "")

	// The person's own password change still works.
	changed := p.call(t, "/v1/auth/password/rewrap", map[string]any{"password": reissueTestPassword, "encrypted_dek_b64": p.encryptedDEK, "new_password": "a new password of the person"})
	dek, err := openPasswordWrap(t, "a new password of the person", changed["encrypted_dek_b64"].(string))
	if err != nil || !bytes.Equal(dek, bytes.Repeat([]byte{0x22}, 32)) {
		t.Fatalf("the person's password change: %v", err)
	}
}

// dek_rotate_to_new_password wraps the device's DEK for a new password without
// asking for the old one. Alone it would give a holder of a session a wrap of
// the true DEK under a password of its own, which every comparison of the DEK
// passes, so the App reaches it only behind the old password.
func TestNoAppRouteWrapsThePersonalDEKWithoutTheOldPassword(t *testing.T) {
	for path, route := range appRoutes {
		if route.action == proto.ActionDEKRotateToNewPassword {
			t.Errorf("%s runs %s alone", path, route.action)
		}
	}
	server := newTestServer(t)
	session, csrf := openTestSession(t, server)
	for _, body := range []map[string]any{
		{"new_password": "a password of the attacker"},
		{"password": "", "encrypted_dek_b64": "", "new_password": "a password of the attacker"},
	} {
		if code, result, text := callRoute(t, server, session, csrf, "/v1/auth/password/rewrap", body); code == 200 && result.Success {
			t.Errorf("a rewrap without the old password: %s", text)
		}
	}
}

// A KNOWN LIMIT, not a goal (docs/protocol.md, "Recovery key re-issue"):
// whoever holds the local secret and knows the DragPass password answers the
// confirmation without a person at a terminal and gets both account keys, and
// with the signing key it can record an operator verifier of its own. A change
// that closes this has to change this test and the document together.
func TestKnownLimitLocalSecretAndPasswordGetTheAccountKey(t *testing.T) {
	p := startReissueProcess(t)
	token := p.open(t, operatorTestChallenge, "record", 10*time.Minute)
	request := p.openConfirmation(t)
	channel, err := DialOperatorCommand(p.address, p.secret)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := channel.ConfirmReissue(reissueTestChallenge, []byte(reissueTestPassword)); err != nil || !data.Confirmed {
		t.Fatalf("the limit no longer holds; update docs/protocol.md too: %+v %v", data, err)
	}
	accountKey := p.openReissued(t, p.call(t, "/v1/auth/recovery-key/reissue-prepare", with(request, map[string]any{"new_recovery_key": reissueTestNewKey})))

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier := base64.StdEncoding.EncodeToString(public)
	signature, err := crypto.SignData(accountKey, proto.OperatorRecoveryVerifierCanonical(operatorTestChallenge, verifier))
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

// A restarted Keeper knows nothing of a confirmation.
func TestReissueConfirmationEndsWithTheKeeperProcess(t *testing.T) {
	p := startReissueProcess(t)
	request := p.openConfirmation(t)
	channel, err := DialOperatorCommand(p.address, p.secret)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := channel.ConfirmReissue(reissueTestChallenge, []byte(reissueTestPassword)); err != nil || !data.Confirmed {
		t.Fatalf("confirm: %+v %v", data, err)
	}
	p.owner.kill()
	p.owner = startAppService(t, p.dir, p.address, "KEEPER_E2E_KEYRING_FILE="+p.keyringFile)
	p.app = &testAppClient{address: p.address, origin: testOrigin, pairingKey: p.secret.AppPairingKey()}
	if err := p.app.open(); err != nil {
		t.Fatal(err)
	}
	p.refused(t, "/v1/auth/recovery-key/reissue-prepare", with(request, map[string]any{"new_recovery_key": reissueTestNewKey}), "not_found")
	p.refused(t, "/v1/auth/recovery-key/confirmation/result", map[string]string{"challenge_id": reissueTestChallenge}, "not_found")
}

func TestAccountCommandRefusesInputThatIsNotATerminal(t *testing.T) {
	p := startReissueProcess(t)
	before := p.keyring(t)
	p.openConfirmation(t)
	cmd := p.accountCommand(t)
	cmd.Stdin = strings.NewReader("yes\n" + reissueTestPassword + "\n")
	output, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(output), "must run in a terminal window") {
		t.Fatalf("piped input: %v\n%s", err, output)
	}
	p.wantState(t, "waiting")
	p.checkNoSecretLeft(t, before, string(output))
}

// The browser E2E has no terminal: only a keeper_e2e build reads the password
// from a file it names (e2e_release_test.go shows that a release build refuses
// the variable).
func TestE2EAccountCommandReadsThePasswordFromTheNamedFile(t *testing.T) {
	p := startReissueProcess(t)
	before := p.keyring(t)
	request := p.openConfirmation(t)
	passwordFile := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(passwordFile, []byte(reissueTestPassword+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	output, err := p.accountCommand(t, "KEEPER_E2E_ACCOUNT_PASSWORD_FILE="+passwordFile).CombinedOutput()
	if err != nil || !strings.Contains(string(output), "Confirmed.") {
		t.Fatalf("%v\n%s", err, output)
	}
	p.wantState(t, "confirmed")
	p.openReissued(t, p.call(t, "/v1/auth/recovery-key/reissue-prepare", with(request, map[string]any{"new_recovery_key": reissueTestNewKey})))
	p.checkNoSecretLeft(t, before, string(output))
}
