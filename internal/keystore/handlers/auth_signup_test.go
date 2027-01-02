package handlers

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	keepercrypto "github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/recoverykey"
	"github.com/dragpass/keeper/internal/keystore/secure"
	"github.com/dragpass/keeper/internal/keystore/sessions"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

func TestHandleAuthSignupPrepareDoesNotReturnSecrets(t *testing.T) {
	deps, _, store := newTestDeps(t)
	setKeychainDeviceKey(t, store, bytes.Repeat([]byte{0x44}, 32))
	password := "correct horse battery staple"
	deps.Rand = bytes.NewReader(bytes.Repeat([]byte{0x01}, 128))

	response := HandleAuthSignupPrepare(deps, proto.AuthSignupPrepareRequest{
		Alias: "alice", Password: password, RecoveryKey: "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ",
	})
	if !response.Success {
		t.Fatalf("HandleAuthSignupPrepare: %s", response.Error)
	}
	data := response.Data.(proto.AuthSignupPrepareResponseData)
	if data.AccountID == "" || data.EnrollmentSignature == "" {
		t.Fatalf("account enrollment proof missing: %+v", data)
	}
	parsedPublicKey, err := cryptotest.ParsePublicKey(data.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	enrollmentSignature, err := base64.StdEncoding.DecodeString(data.EnrollmentSignature)
	if err != nil || keepercrypto.VerifySignature(
		cryptotest.Public(parsedPublicKey),
		proto.AccountKeyEnrollmentCanonical(data.AccountID, keepercrypto.AccountKeyFingerprint([]byte(data.PublicKey))),
		enrollmentSignature,
	) != nil {
		t.Fatal("account enrollment signature does not bind the returned account ID and public key")
	}
	if data.PasswordWrappedDEKB64 == "" || data.DeviceWrappedDEKB64 == "" || data.RecoveryAuthSeed == "" {
		t.Fatalf("encrypted signup material missing: %+v", data)
	}
	if data.PublicKey == "" || data.Signature == "" || data.RecoveryWrappedKeeper == "" {
		t.Fatalf("identity material missing: %+v", data)
	}
	if _, err := proto.VerifyAccountEncryptionKey(data.AccountID, data.PublicKey,
		data.EncryptionPublicKey, data.EncryptionKeyAlg, data.EncryptionKeySignature); err != nil {
		t.Fatalf("the signing key does not vouch for the returned encryption key: %v", err)
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	for _, forbidden := range []string{password, "recovery_key\"", "wrap_key"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("response contains forbidden secret field/value %q", forbidden)
		}
	}
}

func TestHandleAuthSignupPrepareUsesAppPassword(t *testing.T) {
	deps, _, store := newTestDeps(t)
	setKeychainDeviceKey(t, store, bytes.Repeat([]byte{0x55}, 32))
	deps.Rand = bytes.NewReader(bytes.Repeat([]byte{0x02}, 128))

	response := HandleAuthSignupPrepare(deps, proto.AuthSignupPrepareRequest{
		Alias: "alice", Password: "correct horse battery staple",
		RecoveryKey: "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ",
	})
	if !response.Success {
		t.Fatalf("HandleAuthSignupPrepare: %s", response.Error)
	}
}

func TestHandleAuthSignupPrepareRejectsShortPassword(t *testing.T) {
	deps, _, store := newTestDeps(t)
	setKeychainDeviceKey(t, store, bytes.Repeat([]byte{0x22}, 32))

	response := HandleAuthSignupPrepare(deps, proto.AuthSignupPrepareRequest{Alias: "alice", Password: "short", RecoveryKey: "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ"})
	if response.Success || response.ErrorCode != "validation_error" {
		t.Fatalf("response = %+v", response)
	}
	if deps.RecoveryKeySessions.Size() != 0 {
		t.Fatal("short password must not leave a recovery key handle")
	}
}

func TestHandleAuthSignupPrepareCountsUnicodeCharacters(t *testing.T) {
	deps, _, store := newTestDeps(t)
	setKeychainDeviceKey(t, store, bytes.Repeat([]byte{0x22}, 32))

	response := HandleAuthSignupPrepare(deps, proto.AuthSignupPrepareRequest{Alias: "alice", Password: "가나다라", RecoveryKey: "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ"})
	if response.Success || response.ErrorCode != "validation_error" {
		t.Fatalf("response = %+v", response)
	}
	if deps.RecoveryKeySessions.Size() != 0 {
		t.Fatal("short Unicode password must not leave a recovery key handle")
	}
}

func TestHandleAuthSignupPrepareCreatesDeviceKeyInsideKeeper(t *testing.T) {
	deps, _, store := newTestDeps(t)
	deps.Rand = bytes.NewReader(bytes.Repeat([]byte{0x03}, 256))

	response := HandleAuthSignupPrepare(deps, proto.AuthSignupPrepareRequest{Alias: "alice", Password: "correct horse battery staple", RecoveryKey: "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ"})
	if !response.Success {
		t.Fatalf("HandleAuthSignupPrepare: %s", response.Error)
	}
	stored, err := keychain.GetDeviceKey(store)
	if err != nil {
		t.Fatalf("GetDeviceKey: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(stored)
	if err != nil || len(raw) != 32 {
		t.Fatalf("stored device key is invalid")
	}
}

func TestHandleAuthRecoveryReissuePrepareKeepsRKOutOfResponse(t *testing.T) {
	deps, _, store := newTestDeps(t)
	active, err := keepercrypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatalf("GenerateRSAKeyPair: %v", err)
	}
	activePEM := active.PrivateKey
	if err := testdouble.SaveActiveAccountKeys(store, active, testdouble.AccountID); err != nil {
		t.Fatal(err)
	}
	deps.Rand = bytes.NewReader(bytes.Repeat([]byte{0x05}, 128))

	if _, _, err := keychain.SetAccountBinding(store, testdouble.AccountID, "alice", true); err != nil {
		t.Fatal(err)
	}
	wrapped := bundleUnder(t, "TEST-KEYT-ESTK-EYTE-STKE-Y234", "alice", recoveryBundleOf(t, active))
	request := recoveryBasisRequest(testdouble.AccountID, active, active, wrapped, "TEST-KEYT-ESTK-EYTE-STKE-Y234", time.Now().Unix())
	request.NewRecoveryKey = "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ"
	response := HandleAuthRecoveryReissuePrepare(deps, request)
	if !response.Success {
		t.Fatalf("HandleAuthRecoveryReissuePrepare: %s", response.Error)
	}
	data := response.Data.(proto.AuthRecoveryReissuePrepareResponseData)
	if data.RecoveryAuthSeed == "" || data.RecoveryWrappedKeeper == "" {
		t.Fatalf("reissue material missing: %+v", data)
	}

	_, wrapKey, err := recoverykey.Derive([]byte("ABCD-EFGH-JKLM-NPQR-STUV-WXYZ"), "alice", data.RecoveryKeyVersion)
	if err != nil {
		t.Fatalf("derive recovery key: %v", err)
	}
	decrypted, err := keepercrypto.AESGCMDecryptBase64(wrapKey, data.RecoveryWrappedKeeper)
	secure.Zeroize(wrapKey)
	if err != nil {
		t.Fatalf("decrypt wrapped keeper: %v", err)
	}
	signingKey, encryptionKey, _, err := recoverykey.ParseBundle(decrypted)
	secure.Zeroize(decrypted)
	if err != nil || string(signingKey) != activePEM ||
		string(encryptionKey) != testdouble.EncryptionPairOf(active.PublicKey).PrivateKey {
		t.Fatalf("the recovery bundle does not hold the active private keys (%v)", err)
	}
	parsed, err := proto.ParseRecoveryKeyReissueRequest(request.ChallengeToken)
	if err != nil {
		t.Fatal(err)
	}
	canonical := proto.RecoveryKeyReissueCanonical(parsed, data.RecoveryKeyVersion, data.RecoveryAuthSeed, data.RecoveryWrappedKeeper)
	if err := verifyStatementSignature([]byte(active.PublicKey), data.KeyProofSignature, canonical); err != nil {
		t.Fatalf("key proof does not verify against the wrapped key's public key: %v", err)
	}

	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	for _, forbidden := range []string{"recovery_key\"", "wrap_key", activePEM} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("reissue response contains forbidden secret field/value %q", forbidden)
		}
	}
}

// A rotation whose server complete may have landed but whose promote did
// not: the active key may be the account's previous one, so wrapping it
// under a new RK24 would hand the server an RK24 that recovers nothing.
func TestHandleAuthRecoveryReissuePrepareRefusesWhileRotationPending(t *testing.T) {
	deps, _, store := newTestDeps(t)
	active, err := keepercrypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatalf("GenerateRSAKeyPair: %v", err)
	}
	pending, err := keepercrypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatalf("GenerateRSAKeyPair: %v", err)
	}
	if err := testdouble.SaveActiveAccountKeys(store, active, testdouble.AccountID); err != nil {
		t.Fatal(err)
	}
	if err := keychain.StagePendingAccountKeys(store, testdouble.AccountKeysOf(pending, testdouble.AccountID)); err != nil {
		t.Fatal(err)
	}

	if _, _, err := keychain.SetAccountBinding(store, testdouble.AccountID, "alice", true); err != nil {
		t.Fatal(err)
	}
	wrapped := bundleUnder(t, "TEST-KEYT-ESTK-EYTE-STKE-Y234", "alice", recoveryBundleOf(t, active))
	request := recoveryBasisRequest(testdouble.AccountID, active, active, wrapped, "TEST-KEYT-ESTK-EYTE-STKE-Y234", time.Now().Unix())
	request.NewRecoveryKey = "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ"
	response := HandleAuthRecoveryReissuePrepare(deps, request)
	if response.Success || response.ErrorCode != "account_key_rotation_pending" {
		t.Fatalf("response = %+v, want account_key_rotation_pending", response)
	}
	if got, _ := keychain.GetPendingPrivateKey(store); got != pending.PrivateKey {
		t.Fatal("refused reissue changed the pending key")
	}
}

func TestRecoveryKeySessionErrorsMapToSessionCodes(t *testing.T) {
	if response := sessionUseError(sessions.ErrRecoveryKeySessionNotFound, "test"); response.ErrorCode != "not_found" {
		t.Fatalf("not found response = %+v", response)
	}
}

func TestHandleAuthRecoveryBeginAndPrepareKeepRKOutOfResponse(t *testing.T) {
	deps, _, _ := newTestDeps(t)
	enteredRecoveryKey := "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ"
	deps.Rand = bytes.NewReader(bytes.Repeat([]byte{0x02}, 256))

	oldKeypair, err := keepercrypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatalf("GenerateRSAKeyPair: %v", err)
	}
	_, oldWrapKey, err := recoverykey.Derive([]byte(enteredRecoveryKey), "alice", recoverykey.Version)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	wrappedOldKey, err := keepercrypto.AESGCMEncryptBase64(rand.Reader, oldWrapKey, []byte(recoveryBundleOf(t, oldKeypair)))
	secure.Zeroize(oldWrapKey)
	if err != nil {
		t.Fatalf("AESGCMEncryptBase64: %v", err)
	}

	beginResponse := HandleAuthRecoveryBegin(deps, proto.AuthRecoveryBeginRequest{
		Alias:       "alice",
		RecoveryKey: enteredRecoveryKey,
	})
	if !beginResponse.Success {
		t.Fatalf("HandleAuthRecoveryBegin: %s", beginResponse.Error)
	}
	beginData := beginResponse.Data.(proto.AuthRecoveryBeginResponseData)

	prepareResponse := HandleAuthRecoveryPrepare(deps, proto.AuthRecoveryPrepareRequest{
		AccountID:          "11111111-1111-4111-8111-111111111111",
		RotatedAt:          1758240000,
		Alias:              "alice",
		EnteredKeyHandle:   beginData.EnteredKeyHandle,
		ChallengeToken:     "server-challenge",
		Signature:          "server-signature",
		WrappedKeeperB64:   wrappedOldKey,
		RecoveryKeyVersion: recoverykey.Version,
		ServerKeyVersion:   1,
		NewRecoveryKey:     "ZYXW-VUTS-RQPN-MLKJ-HGFE-DCBA",
	})
	if !prepareResponse.Success {
		t.Fatalf("HandleAuthRecoveryPrepare: %s", prepareResponse.Error)
	}
	data := prepareResponse.Data.(proto.AuthRecoveryPrepareResponseData)
	t.Cleanup(func() {
		deps.RecoverySessions.Close(data.RecoveryHandle)
	})
	if _, err := proto.VerifyAccountEncryptionKey("11111111-1111-4111-8111-111111111111", data.NewPublicKey,
		data.NewEncryptionPublicKey, data.NewEncryptionKeyAlg, data.NewEncryptionKeySignature); err != nil {
		t.Fatalf("the new signing key does not vouch for the new encryption key: %v", err)
	}
	if data.OldChallengeSignature == "" || data.NewPublicKey == "" || data.NewWrappedKeeper == "" {
		t.Fatalf("recovery output missing: %+v", data)
	}
	if exists, _ := deps.RecoveryKeySessions.Status(beginData.EnteredKeyHandle); exists {
		t.Fatal("prepare must consume the entered recovery key handle")
	}
	if exists, _ := deps.RecoverySessions.Status(data.RecoveryHandle); !exists {
		t.Fatal("old private key handle must remain for group DEK rewrap")
	}

	encoded, err := json.Marshal(prepareResponse)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	for _, forbidden := range []string{enteredRecoveryKey, "wrap_key", "recovery_key\""} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("prepare response contains forbidden secret field/value %q", forbidden)
		}
	}
}
