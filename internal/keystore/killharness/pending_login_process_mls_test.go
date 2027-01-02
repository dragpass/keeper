//go:build mls && cgo

// pending_login_process_mls_test.go — the sign-in with a staged account key
// (a recovery the server accepted whose page was lost before
// save_session_code), on the Keeper binary, killed between the steps and in
// the middle of the promotion. Nothing before save_session_code writes, and
// the promotion starts only once the server's session code opened with the
// staged key, so no kill leaves a key active that the server did not accept.

package killharness

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/crypto/pbkdf2"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
	"github.com/dragpass/keeper/internal/keystore/handlers"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

const pendingPassword = "correct horse battery staple"

func (d *device) keyringPath() string { return filepath.Join(d.dir, "keyring.json") }

func (d *device) keyringBytes() []byte {
	d.t.Helper()
	raw, err := os.ReadFile(d.keyringPath())
	if err != nil {
		d.t.Fatal(err)
	}
	return raw
}

func (d *device) keyringEntries() map[string]string {
	d.t.Helper()
	var entries map[string]string
	if err := json.Unmarshal(d.keyringBytes(), &entries); err != nil {
		d.t.Fatal(err)
	}
	return entries
}

// stage adds the staged account keys of a recovery to the keyring file, as a
// prepare the server then accepted would have left them.
func (d *device) stage(pair *crypto.KeyPair) {
	d.t.Helper()
	entries := d.keyringEntries()
	slot := testdouble.NewMemorySecretStore()
	if err := keychain.StagePendingRecoveryKeypair(slot, testdouble.AccountKeysOf(pair, d.account)); err != nil {
		d.t.Fatal(err)
	}
	for item, value := range slot.Snapshot() {
		entries[item] = value
	}
	entries[config.Service+"|"+config.SessionCode] = "session-code-of-the-old-key"
	raw, err := json.Marshal(entries)
	if err != nil {
		d.t.Fatal(err)
	}
	if err := os.WriteFile(d.keyringPath(), raw, 0o600); err != nil {
		d.t.Fatal(err)
	}
}

// passwordWrappedDEK is the server's accounts.encrypted_dek for password:
// salt(16) || iv(12) || AES-GCM(PBKDF2(password), DEK).
func passwordWrappedDEK(t *testing.T, password string) string {
	t.Helper()
	salt := make([]byte, handlers.DekSaltLength)
	dek := make([]byte, 32)
	iv := make([]byte, 12)
	for _, b := range [][]byte{salt, dek, iv} {
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
	}
	kek := pbkdf2.Key([]byte(password), salt, handlers.DekPBKDF2Iterations, handlers.DekKEKLength, sha256.New)
	block, err := aes.NewCipher(kek)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	out := append(append(salt, iv...), gcm.Seal(nil, iv, dek, nil)...)
	return base64.StdEncoding.EncodeToString(out)
}

func encryptTo(t *testing.T, publicKeyPEM, code string) string {
	t.Helper()
	key, err := cryptotest.ParsePublicKey(publicKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := crypto.EncryptData(cryptotest.Public(key), []byte(code))
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(encrypted)
}

func pendingChallenge(t *testing.T, fingerprint, password, encryptedDEK string) proto.AuthLoginPendingSignChallengeRequest {
	const challenge = "server-login-challenge"
	return proto.AuthLoginPendingSignChallengeRequest{
		ChallengeToken: challenge, Signature: sign(t, challenge), ServerKeyVersion: 1,
		AccountKeyFingerprint:      fingerprint,
		AccountKeySignature:        sign(t, proto.LoginAccountKeyBinding(challenge, fingerprint)),
		AccountKeyServerKeyVersion: 1,
		Password:                   password, EncryptedDEKB64: encryptedDEK,
	}
}

// saveRequest is the server's session code for the account whose signing
// public key is given, encrypted to that account's encryption key.
func saveRequest(t *testing.T, publicKeyPEM, code string) proto.SaveSessionCodeRequest {
	encrypted := encryptTo(t, testdouble.EncryptionPairOf(publicKeyPEM).PublicKey, code)
	return proto.SaveSessionCodeRequest{EncryptedSessionCode: encrypted, Signature: sign(t, encrypted), ServerKeyVersion: 1}
}

func TestKeeperKilledDuringAPendingSignInNeverPromotesAKeyTheServerDidNotAccept(t *testing.T) {
	d := newDevice(t, hAlice)
	staged, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	other, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	d.stage(staged)
	stagedFP := crypto.AccountKeyFingerprint([]byte(staged.PublicKey))
	encryptedDEK := passwordWrappedDEK(t, pendingPassword)
	lost := d.keyringBytes()

	p := d.start("", 0)
	var aliasData proto.AuthLoginPendingSignAliasResponseData
	p.must(proto.ActionAuthLoginPendingSignAlias, proto.AuthLoginPendingSignAliasRequest{Alias: "alice"}, &aliasData)
	if len(aliasData.Candidates) != 1 || aliasData.Candidates[0].PublicKeyFingerprint != stagedFP {
		t.Fatalf("candidates = %+v", aliasData.Candidates)
	}
	p.refused(proto.ActionAuthLoginPendingSignChallenge,
		pendingChallenge(t, stagedFP, "not the password at all", encryptedDEK), "password_invalid")
	p.refused(proto.ActionAuthLoginPendingSignChallenge,
		pendingChallenge(t, crypto.AccountKeyFingerprint([]byte(other.PublicKey)), pendingPassword, encryptedDEK), "not_found")
	var signed proto.SignChallengeTokenResponseData
	p.must(proto.ActionAuthLoginPendingSignChallenge, pendingChallenge(t, stagedFP, pendingPassword, encryptedDEK), &signed)
	if !bytes.Equal(d.keyringBytes(), lost) {
		t.Fatal("the pending sign-in wrote to the keyring")
	}

	// Killed between the sign-in and save_session_code: nothing to finish.
	p.killAndAssertKilled()
	if !bytes.Equal(d.keyringBytes(), lost) {
		t.Fatal("a kill after the pending sign-in changed the keyring")
	}

	// A session code the server encrypted to some other key promotes nothing.
	p = d.start("", 0)
	p.refused(proto.ActionSaveSessionCode, saveRequest(t, other.PublicKey, "someone-elses-code"), "crypto_failure")
	if !bytes.Equal(d.keyringBytes(), lost) {
		t.Fatal("a session code for another key changed the keyring")
	}
	p.kill()

	accepted := saveRequest(t, staged.PublicKey, "reissued-session-code")
	p = d.start("", 0)
	p.must(proto.ActionSaveSessionCode, accepted, nil)
	done := d.keyringEntries()
	if done[config.Service+"|"+config.DragPassKeeperPrivateKey] != staged.PrivateKey ||
		done[config.Service+"|"+config.DragPassKeeperPublicKey] != staged.PublicKey ||
		done[config.Service+"|"+config.SessionCode] != "reissued-session-code" {
		t.Fatal("the save did not promote the staged keys")
	}
	if _, left := done[config.Service+"|"+config.PendingRecoveryKeeperPublicKey]; left {
		t.Fatal("the staged slots outlived the promotion")
	}
	promoted := d.keyringBytes()
	p.must(proto.ActionSaveSessionCode, accepted, nil)
	if !bytes.Equal(d.keyringBytes(), promoted) {
		t.Fatal("a repeated save changed the keyring")
	}
	p.refused(proto.ActionAuthLoginPendingSignAlias, proto.AuthLoginPendingSignAliasRequest{Alias: "alice"}, "not_found")
}

// Killed after the record of the generation (0) and after each of the four
// writes of a promotion: the staged slot is still complete, no use of the
// active keys mixes the two generations, and the sign-in the client is sent to
// works and its save finishes it. At 0 nothing is copied yet and the old keys
// are still whole, but the server has replaced them, so they are refused too.
// Until the last write the staged keys cannot be aborted.
func TestKeeperKilledBetweenTheWritesOfAPromotionResumesIt(t *testing.T) {
	item := func(name string) string { return config.Service + "|" + name }
	for written := 0; written <= keychain.AccountKeyPromotionWrites; written++ {
		t.Run(strconv.Itoa(written), func(t *testing.T) {
			d := newDevice(t, hAlice)
			staged, err := crypto.GenerateRSAKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			d.stage(staged)
			before := d.keyringEntries()
			oldPublic := before[item(config.DragPassKeeperPublicKey)]
			accepted := saveRequest(t, staged.PublicKey, "reissued-session-code")

			p := d.start(keychain.CrashAccountKeyPromotionAfter(written), 0)
			p.parkAt(proto.ActionSaveSessionCode, accepted)
			p.killAndAssertKilled()
			mid := d.keyringEntries()
			changed := 0
			for _, name := range []string{
				config.DragPassKeeperEncryptionPrivateKey, config.DragPassKeeperEncryptionPublicKey,
				config.DragPassKeeperPublicKey, config.DragPassKeeperPrivateKey,
			} {
				if mid[item(name)] != before[item(name)] {
					changed++
				}
			}
			if changed != written {
				t.Fatalf("%d active items were written at the crash point, want %d", changed, written)
			}
			generation := item(keychain.AccountKeyGenerationAccount(hAlice, crypto.AccountKeyFingerprint([]byte(staged.PublicKey))))
			if before[generation] != "" || mid[generation] == "" {
				t.Fatal("the generation was not recorded before the first active item")
			}
			for _, name := range []string{
				config.PendingRecoveryKeeperPrivateKey, config.PendingRecoveryKeeperPublicKey,
				config.PendingRecoveryKeeperEncryptionPrivateKey, config.PendingRecoveryKeeperEncryptionPublicKey,
			} {
				if mid[item(name)] == "" || mid[item(name)] != before[item(name)] {
					t.Fatalf("%s was dropped before the promotion finished", name)
				}
			}

			p = d.start("", 0)
			signs := ""
			if p.call(proto.ActionSignAliasWithTimestamp, proto.SignAliasWithTimestampRequest{Alias: "alice"}).Success {
				signs = mid[item(config.DragPassKeeperPrivateKey)]
			}
			opens := ""
			for public, private := range map[string]string{
				oldPublic:        before[item(config.DragPassKeeperPrivateKey)],
				staged.PublicKey: staged.PrivateKey,
			} {
				grant := encryptTo(t, testdouble.EncryptionPairOf(public).PublicKey, string(bytes.Repeat([]byte{7}, 32)))
				if p.call(proto.ActionGroupSessionOpen, proto.GroupSessionOpenRequest{EncryptedGroupDEK: grant, WrappingAlg: wrapLabel}).Success {
					if opens != "" {
						t.Fatal("grants to both generations open")
					}
					opens = private
				}
			}
			if signs != "" && opens != "" && signs != opens {
				t.Fatal("one generation's key signs while another generation's key opens grants")
			}
			if written < keychain.AccountKeyPromotionWrites {
				if signs != "" || opens != "" {
					t.Fatal("an active key is usable during a stopped promotion")
				}
				p.refused(proto.ActionAuthRecoveryAbort, proto.AuthRecoveryAbortRequest{NewPublicKey: staged.PublicKey}, "account_key_staged")
			}
			if written == keychain.AccountKeyPromotionWrites && (signs != staged.PrivateKey || opens != staged.PrivateKey) {
				t.Fatal("a promotion with all four items written is not usable")
			}

			// The sign-in that gets the session code: with the staged keys
			// until the last write, then the normal one again.
			challenge := pendingChallenge(t, crypto.AccountKeyFingerprint([]byte(staged.PublicKey)),
				pendingPassword, passwordWrappedDEK(t, pendingPassword))
			if written == keychain.AccountKeyPromotionWrites {
				p.refused(proto.ActionAuthLoginPendingSignChallenge, challenge, "validation_error")
				p.must(proto.ActionSignChallengeToken, proto.SignChallengeTokenRequest{
					ChallengeToken: challenge.ChallengeToken, Signature: challenge.Signature, ServerKeyVersion: 1,
				}, nil)
			} else {
				var aliasData proto.AuthLoginPendingSignAliasResponseData
				p.must(proto.ActionAuthLoginPendingSignAlias, proto.AuthLoginPendingSignAliasRequest{Alias: "alice"}, &aliasData)
				if len(aliasData.Candidates) != 1 || aliasData.Candidates[0].PublicKeyFingerprint != challenge.AccountKeyFingerprint {
					t.Fatalf("candidates = %+v", aliasData.Candidates)
				}
				p.must(proto.ActionAuthLoginPendingSignChallenge, challenge, nil)
			}

			p.must(proto.ActionSaveSessionCode, accepted, nil)
			done := d.keyringEntries()
			if done[item(config.DragPassKeeperPrivateKey)] != staged.PrivateKey ||
				done[item(config.DragPassKeeperPublicKey)] != staged.PublicKey ||
				done[item(config.DragPassKeeperEncryptionPrivateKey)] != testdouble.EncryptionPairOf(staged.PublicKey).PrivateKey ||
				done[item(config.DragPassKeeperEncryptionPublicKey)] != before[item(config.PendingRecoveryKeeperEncryptionPublicKey)] ||
				done[item(config.SessionCode)] != "reissued-session-code" {
				t.Fatal("the repeated save did not finish the promotion")
			}
			if done[generation] != mid[generation] {
				t.Fatal("the repeated save changed the record of the generation")
			}
			if _, left := done[item(config.PendingRecoveryKeeperPrivateKey)]; left {
				t.Fatal("the staged slot outlived the promotion")
			}
		})
	}
}
