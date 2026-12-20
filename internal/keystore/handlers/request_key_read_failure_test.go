package handlers

import (
	"errors"
	"testing"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// getFaultStore fails the read of chosen items and passes everything else
// to the store under it.
type getFaultStore struct {
	keychain.SecretStore
	fail map[string]error
}

func (s *getFaultStore) Get(service, account string) (string, error) {
	if err, ok := s.fail[account]; ok {
		return "", err
	}
	return s.SecretStore.Get(service, account)
}

var errKeyringRead = errors.New("secret service: connection closed")

const requestKeyTestCanonical = "dp-req-v1\nGET\n/x\n\n1\nn\n0\na\nt\nd"

// requestKeyReadFailure stores a request key and returns deps whose store
// fails the read of the named items.
func requestKeyReadFailure(t *testing.T, items ...string) (Deps, map[string]string) {
	t.Helper()
	deps, _, store := newTestDeps(t)
	storeGoldenRequestKey(t, deps)
	fail := make(map[string]error, len(items))
	for _, item := range items {
		fail[item] = errKeyringRead
	}
	deps.Store = &getFaultStore{SecretStore: store, fail: fail}
	return deps, store.Snapshot()
}

// A client reads not_found as "this device has no request key" and sends its
// request unsigned, which the server refuses for a device that has one. A
// key that could not be read is not an absent key (lv202).
func TestSignRequest_UnreadableKeyIsNotAnAbsentKey(t *testing.T) {
	for name, item := range map[string]string{
		"private key": config.DragPassRequestSigningPrivateKey,
		"public key":  config.DragPassRequestSigningPublicKey,
	} {
		t.Run(name, func(t *testing.T) {
			deps, _ := requestKeyReadFailure(t, item)
			wantCode(t, HandleSignRequest(deps, proto.SignRequestRequest{
				CanonicalRequest: requestKeyTestCanonical,
			}), string(errs.ErrCodeStorageFailure))
			wantCode(t, HandleSignAppSessionRefresh(deps, goldenAppRefreshRequest()),
				string(errs.ErrCodeStorageFailure))
		})
	}
}

func TestSignRequest_AbsentKeyIsNotFound(t *testing.T) {
	deps, _, _ := newTestDeps(t)
	wantCode(t, HandleSignRequest(deps, proto.SignRequestRequest{
		CanonicalRequest: requestKeyTestCanonical,
	}), string(errs.ErrCodeNotFound))
	wantCode(t, HandleSignAppSessionRefresh(deps, goldenAppRefreshRequest()),
		string(errs.ErrCodeNotFound))
}

// A signature whose key id cannot be named is refused by the server as a bad
// signature, which ends the session on the client.
func TestSignRequest_PrivateKeyWithoutItsPublicKeyDoesNotSign(t *testing.T) {
	deps, _, store := newTestDeps(t)
	storeGoldenRequestKey(t, deps)
	if err := store.Delete(config.Service, config.DragPassRequestSigningPublicKey); err != nil {
		t.Fatalf("delete pub: %v", err)
	}
	wantCode(t, HandleSignRequest(deps, proto.SignRequestRequest{
		CanonicalRequest: requestKeyTestCanonical,
	}), string(errs.ErrCodeStorageFailure))
}

// request_key_generate creates a key only when there is none. Created over a
// key that merely could not be read, the new one replaces the key the server
// knows this device by.
func TestRequestKeyGenerate_UnreadableKeyIsNotReplaced(t *testing.T) {
	deps, before := requestKeyReadFailure(t, config.DragPassRequestSigningPublicKey)

	wantCode(t, HandleRequestKeyGenerate(deps, proto.RequestKeyGenerateRequest{}),
		string(errs.ErrCodeStorageFailure))

	after := deps.Store.(*getFaultStore).SecretStore.(interface{ Snapshot() map[string]string }).Snapshot()
	if len(after) != len(before) {
		t.Fatalf("store changed: %d items, was %d", len(after), len(before))
	}
	for key, value := range before {
		if after[key] != value {
			t.Fatalf("item %q was replaced", key)
		}
	}
}

func TestRequestKeyStatus_UnreadableKeyIsNotAnAbsentKey(t *testing.T) {
	deps, _ := requestKeyReadFailure(t, config.DragPassRequestSigningPublicKey)
	wantCode(t, HandleRequestKeyStatus(deps, proto.RequestKeyStatusRequest{}),
		string(errs.ErrCodeStorageFailure))

	absent, _, _ := newTestDeps(t)
	resp := HandleRequestKeyStatus(absent, proto.RequestKeyStatusRequest{})
	if !resp.Success || resp.Data.(proto.RequestKeyStatusResponseData).HasActive {
		t.Fatalf("an absent key is has_active=false, got %+v", resp)
	}
}

// The answer of a prepare names the old key by its fingerprint. Without the
// public key it would name the fingerprint of nothing, and a pending key
// would be staged for a rotation the server cannot match.
func TestRotateRequestKeyPrepare_UnreadableKeyIsNotAnAbsentKey(t *testing.T) {
	for name, item := range map[string]string{
		"private key": config.DragPassRequestSigningPrivateKey,
		"public key":  config.DragPassRequestSigningPublicKey,
	} {
		t.Run(name, func(t *testing.T) {
			deps, before := requestKeyReadFailure(t, item)

			wantCode(t, HandleRotateRequestKeyPrepare(deps,
				proto.RotateRequestKeyPrepareRequest{ChallengeToken: rotationTestChallenge}),
				string(errs.ErrCodeStorageFailure))

			after := deps.Store.(*getFaultStore).SecretStore.(interface{ Snapshot() map[string]string }).Snapshot()
			if len(after) != len(before) {
				t.Fatalf("a pending key was staged: %d items, was %d", len(after), len(before))
			}
		})
	}
}

// An unreadable private key behind a readable public key: the status and
// the idempotent generate read only the public key and still answer, and a
// signature is refused without a verdict.
func TestRequestKey_UnreadablePrivateKeyBehindItsPublicKey(t *testing.T) {
	deps, _ := requestKeyReadFailure(t, config.DragPassRequestSigningPrivateKey)

	status := HandleRequestKeyStatus(deps, proto.RequestKeyStatusRequest{})
	if !status.Success || !status.Data.(proto.RequestKeyStatusResponseData).HasActive {
		t.Fatalf("status reads the public key: %+v", status)
	}
	if resp := HandleRequestKeyGenerate(deps, proto.RequestKeyGenerateRequest{}); !resp.Success {
		t.Fatalf("generate returns the existing key: %+v", resp)
	}
	wantCode(t, HandleSignRequest(deps, proto.SignRequestRequest{
		CanonicalRequest: requestKeyTestCanonical,
	}), string(errs.ErrCodeStorageFailure))
}
