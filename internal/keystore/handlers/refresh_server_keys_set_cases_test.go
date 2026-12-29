package handlers

// refresh_server_keys cases shared by the release anchor with a linked-in
// root (refresh_server_keys_release_root_test.go, root non-nil) and the
// keeper_e2e build (refresh_server_keys_e2e_test.go, root from the
// environment or nil for the unsigned allowance).

import (
	"crypto/rsa"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/anchor"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
	"github.com/dragpass/keeper/internal/keystore/verifier"
)

// caseAcceptsSet: a set installs its slots and record, echoes its sequence,
// and version 0 then resolves to its active version.
func caseAcceptsSet(t *testing.T, root *rsa.PrivateKey) {
	deps, _, store := newTestDeps(t)
	k1, k2 := serverKeyForTest(t, 1), serverKeyForTest(t, 2)

	data := refreshOK(t, deps, setRequest(t, root, 1, 2, setKey{version: 1, pem: k1.pem}, setKey{version: 2, pem: k2.pem}))
	if data.RootVerified != (root != nil) || data.Sequence != 1 || data.ActiveVersion != 2 ||
		!reflect.DeepEqual(data.UpdatedVersions, []uint{1, 2}) || len(data.Rejected) != 0 {
		t.Fatalf("response %+v", data)
	}
	for v, want := range map[uint]string{1: k1.pem, 2: k2.pem} {
		if got, _ := keychain.GetServerPublicKeyByVersion(store, v); got != want {
			t.Fatalf("v%d slot not installed", v)
		}
	}
	rec, err := keychain.GetServerKeySetRecord(store)
	if err != nil || rec == nil || rec.Sequence != 1 || rec.ActiveVersion != 2 || len(rec.Keys) != 2 {
		t.Fatalf("record %+v, %v", rec, err)
	}
	if got, err := resolve(t, store, 0); err != nil || got != k2.pem {
		t.Fatalf("v0 resolves to %q, %v; want v2", got, err)
	}
	if root != nil {
		fp, _ := anchor.ComputeRootKeyFingerprint()
		if pin, _ := store.Get(config.Service, config.DragPassServerRootPublicKeyFingerprint); pin != fp {
			t.Fatalf("fingerprint pin %q, want %q", pin, fp)
		}
	}
	v := verifier.NewDefaultServerKeyVerifier(store)
	if err := v.Verify("token", k2.signToken(t, "token"), 0); err != nil {
		t.Fatalf("active key signature refused: %v", err)
	}
	if err := v.Verify("token", k1.signToken(t, "token"), 1); err != nil {
		t.Fatalf("previous key signature refused: %v", err)
	}
}

// caseRefusesLowerSequence (K5, lv174 #1): after sequence 2 with v2 active,
// the older sequence 1 with v1 active is refused and v0 stays on v2.
func caseRefusesLowerSequence(t *testing.T, root *rsa.PrivateKey) {
	deps, _, store := newTestDeps(t)
	k1, k2 := serverKeyForTest(t, 1), serverKeyForTest(t, 2)
	old := setRequest(t, root, 1, 1, setKey{version: 1, pem: k1.pem})
	refreshOK(t, deps, old)
	refreshOK(t, deps, setRequest(t, root, 2, 2, setKey{version: 1, pem: k1.pem}, setKey{version: 2, pem: k2.pem}))

	refusedUnchanged(t, deps, store, old, string(errs.ErrCodeCryptoFailure))
	if got, err := resolve(t, store, 0); err != nil || got != k2.pem {
		t.Fatalf("v0 = %q, %v; want v2", got, err)
	}
}

// caseRefusesEqualSequenceOtherPayload (K6): the same sequence with any
// other content is refused.
func caseRefusesEqualSequenceOtherPayload(t *testing.T, root *rsa.PrivateKey) {
	deps, _, store := newTestDeps(t)
	k1, k2 := serverKeyForTest(t, 1), serverKeyForTest(t, 2)
	refreshOK(t, deps, setRequest(t, root, 2, 1, setKey{version: 1, pem: k1.pem}))

	refusedUnchanged(t, deps, store, setRequest(t, root, 2, 2, setKey{version: 1, pem: k1.pem}, setKey{version: 2, pem: k2.pem}), string(errs.ErrCodeCryptoFailure))
}

// caseIdenticalResendChangesNothing (K7): the installed set sent again
// succeeds, reports no updated version and leaves the store as it was.
func caseIdenticalResendChangesNothing(t *testing.T, root *rsa.PrivateKey) {
	deps, _, store := newTestDeps(t)
	k1, k2 := serverKeyForTest(t, 1), serverKeyForTest(t, 2)
	req := setRequest(t, root, 3, 2, setKey{version: 1, pem: k1.pem}, setKey{version: 2, pem: k2.pem})
	refreshOK(t, deps, req)

	before := store.Snapshot()
	data := refreshOK(t, deps, req)
	if len(data.UpdatedVersions) != 0 || data.Sequence != 3 || data.ActiveVersion != 2 || data.RootVerified != (root != nil) {
		t.Fatalf("identical resend response %+v", data)
	}
	if after := store.Snapshot(); !reflect.DeepEqual(before, after) {
		t.Fatalf("identical resend changed the store: %v", sortedKeys(after))
	}
}

// caseIdenticalResendRepairsSlots (K7a): an identical resend rewrites exactly
// the slots that no longer match the record and leaves the record
// byte-identical. With a root, a resend whose signature does not verify
// repairs nothing.
func caseIdenticalResendRepairsSlots(t *testing.T, root *rsa.PrivateKey) {
	deps, _, store := newTestDeps(t)
	k1, k2, k3 := serverKeyForTest(t, 1), serverKeyForTest(t, 2), serverKeyForTest(t, 3)
	req := setRequest(t, root, 3, 3, setKey{version: 1, pem: k1.pem}, setKey{version: 2, pem: k2.pem}, setKey{version: 3, pem: k3.pem})
	refreshOK(t, deps, req)
	recordBefore := store.Snapshot()[storeKey(config.DragPassServerPublicKeySetRecord)]

	if err := keychain.SaveServerPublicKeyForVersion(store, 1, k3.pem); err != nil {
		t.Fatal(err)
	}
	if err := keychain.DeleteServerPublicKeyForVersion(store, 2); err != nil {
		t.Fatal(err)
	}

	if root != nil {
		bad := req
		bad.KeySet.RootSignature = signSet(t, mustOtherRoot(t), req.KeySet)
		refusedUnchanged(t, deps, store, bad, string(errs.ErrCodeCryptoFailure))
	}

	data := refreshOK(t, deps, req)
	if !reflect.DeepEqual(data.UpdatedVersions, []uint{1, 2}) {
		t.Fatalf("updated_versions = %v, want [1 2]", data.UpdatedVersions)
	}
	for v, want := range map[uint]string{1: k1.pem, 2: k2.pem, 3: k3.pem} {
		if got, _ := keychain.GetServerPublicKeyByVersion(store, v); got != want {
			t.Fatalf("v%d slot not repaired", v)
		}
	}
	if got := store.Snapshot()[storeKey(config.DragPassServerPublicKeySetRecord)]; got != recordBefore {
		t.Fatalf("an identical resend rewrote the record:\n%s\n%s", recordBefore, got)
	}
}

// caseRefusesChangedPEMOfKnownVersion (K8): a newer set may not give a
// version the installed set names another PEM.
func caseRefusesChangedPEMOfKnownVersion(t *testing.T, root *rsa.PrivateKey) {
	deps, _, store := newTestDeps(t)
	k1, k2, k3 := serverKeyForTest(t, 1), serverKeyForTest(t, 2), serverKeyForTest(t, 3)
	refreshOK(t, deps, setRequest(t, root, 1, 2, setKey{version: 1, pem: k1.pem}, setKey{version: 2, pem: k2.pem}))

	refusedUnchanged(t, deps, store, setRequest(t, root, 2, 3, setKey{version: 2, pem: k1.pem}, setKey{version: 3, pem: k3.pem}), string(errs.ErrCodeCryptoFailure))
	if got, err := resolve(t, store, 2); err != nil || got != k2.pem {
		t.Fatalf("v2 = %q, %v; want the installed v2", got, err)
	}
}

// caseExpiredSetInstallsButIsRefusedAtUse (K10, lv174 #2): windows are not
// checked at refresh, so a set whose entries all expired installs; every
// signature check then refuses it outside the window (five minutes of skew
// either side) and accepts it just inside.
func caseExpiredSetInstallsButIsRefusedAtUse(t *testing.T, root *rsa.PrivateKey) {
	deps, _, store := newTestDeps(t)
	k1, k2 := serverKeyForTest(t, 1), serverKeyForTest(t, 2)
	now := time.Now()
	notBefore, notAfter := now.Add(-400*24*time.Hour).Unix(), now.Add(-35*24*time.Hour).Unix()
	refreshOK(t, deps, setRequest(t, root, 1, 2,
		setKey{version: 1, pem: k1.pem, notBefore: notBefore, notAfter: notAfter},
		setKey{version: 2, pem: k2.pem, notBefore: notBefore, notAfter: notAfter}))

	at := func(unix int64) verifier.DefaultServerKeyVerifier {
		v := verifier.NewDefaultServerKeyVerifier(store)
		v.Now = func() time.Time { return time.Unix(unix, 0) }
		return v
	}
	skew := int64(keychain.ServerKeyClockSkew / time.Second)
	token := "decision"
	for _, version := range []uint{0, 2} {
		for _, unix := range []int64{now.Unix(), notAfter + skew + 1, notBefore - skew - 1} {
			err := at(unix).Verify(token, k2.signToken(t, token), version)
			if err == nil || err.Error() != "failed to get server public key: server public key not valid at this time" {
				t.Fatalf("v%d at %d: err = %v, want not valid at this time", version, unix, err)
			}
		}
		for _, unix := range []int64{notAfter + skew, notBefore - skew} {
			if err := at(unix).Verify(token, k2.signToken(t, token), version); err != nil {
				t.Fatalf("v%d at %d (inside the skew): %v", version, unix, err)
			}
		}
	}
}

// slotDeleteRefusingStore refuses to delete one account, to show that a retired
// version is unusable whether or not its slot could be removed.
type slotDeleteRefusingStore struct {
	*testdouble.MemorySecretStore
	account string
}

func (s slotDeleteRefusingStore) Delete(service, account string) error {
	if account == s.account {
		return errors.New("delete refused by the test store")
	}
	return s.MemorySecretStore.Delete(service, account)
}

// caseRetiredVersionIsUnusable (K11, lv174 #4): after a set without v1,
// explicit v1 is not found even though its slot delete failed.
func caseRetiredVersionIsUnusable(t *testing.T, root *rsa.PrivateKey) {
	deps, log, mem := newTestDeps(t)
	store := slotDeleteRefusingStore{MemorySecretStore: mem, account: config.DragPassServerPublicKeyVersionedPrefix + "1"}
	deps.Store = store
	k1, k2 := serverKeyForTest(t, 1), serverKeyForTest(t, 2)
	refreshOK(t, deps, setRequest(t, root, 1, 2, setKey{version: 1, pem: k1.pem}, setKey{version: 2, pem: k2.pem}))
	refreshOK(t, deps, setRequest(t, root, 2, 2, setKey{version: 2, pem: k2.pem}))

	if got, _ := keychain.GetServerPublicKeyByVersion(store, 1); got != k1.pem {
		t.Fatal("the test store did not keep the v1 slot")
	}
	if !log.Contains("could not remove the slot of retired server key v1") {
		t.Fatalf("the failed delete was not logged: %v", log.Messages())
	}
	v := verifier.NewDefaultServerKeyVerifier(store)
	err := v.Verify("token", k1.signToken(t, "token"), 1)
	if err == nil || err.Error() != "failed to get server public key: server public key version not found" {
		t.Fatalf("retired v1: err = %v, want version not found", err)
	}
	if err := v.Verify("token", k2.signToken(t, "token"), 0); err != nil {
		t.Fatalf("active v2: %v", err)
	}
}

// caseCorruptRecordRefusesRefresh (K16): a record that does not parse makes
// refresh answer storage_failure and change nothing.
func caseCorruptRecordRefusesRefresh(t *testing.T, root *rsa.PrivateKey) {
	deps, _, store := newTestDeps(t)
	k1 := serverKeyForTest(t, 1)
	if err := store.Set(config.Service, config.DragPassServerPublicKeySetRecord, "{"); err != nil {
		t.Fatal(err)
	}
	refusedUnchanged(t, deps, store, setRequest(t, root, 5, 1, setKey{version: 1, pem: k1.pem}), string(errs.ErrCodeStorageFailure))
}

// caseGetServerPublicKeyUsesTheInstalledSet (K17): getserverpubkey answers
// the installed set's active key, and the resolver's refusals as codes.
func caseGetServerPublicKeyUsesTheInstalledSet(t *testing.T, root *rsa.PrivateKey) {
	deps, _, store := newTestDeps(t)
	k1, k2 := serverKeyForTest(t, 1), serverKeyForTest(t, 2)
	refreshOK(t, deps, setRequest(t, root, 1, 2, setKey{version: 1, pem: k1.pem}, setKey{version: 2, pem: k2.pem}))
	resp := HandleGetServerPublicKey(deps, proto.GetServerPublicKeyRequest{})
	data, ok := resp.Data.(proto.GetServerPublicKeyResponseData)
	if !resp.Success || !ok || data.PublicKey != k2.pem {
		t.Fatalf("getserverpubkey = %+v, want the active v2", resp)
	}

	deps.Clock = func() time.Time { return time.Now().Add(2 * 365 * 24 * time.Hour) }
	if resp := HandleGetServerPublicKey(deps, proto.GetServerPublicKeyRequest{}); resp.Success || resp.ErrorCode != string(errs.ErrCodeCryptoFailure) {
		t.Fatalf("expired active key: %+v", resp)
	}
	deps.Clock = nil
	if err := keychain.SaveServerPublicKeyForVersion(store, 2, k1.pem); err != nil {
		t.Fatal(err)
	}
	if resp := HandleGetServerPublicKey(deps, proto.GetServerPublicKeyRequest{}); resp.Success || resp.ErrorCode != string(errs.ErrCodeCryptoFailure) {
		t.Fatalf("mismatched slot: %+v", resp)
	}
}

// recordReadFailingStore fails every read of the set record with an error
// that is not keychain.ErrSecretNotFound.
type recordReadFailingStore struct{ *testdouble.MemorySecretStore }

func (s recordReadFailingStore) Get(service, account string) (string, error) {
	if account == config.DragPassServerPublicKeySetRecord {
		return "", errors.New("keychain unavailable")
	}
	return s.MemorySecretStore.Get(service, account)
}

// caseRecordReadErrorRefusesRefresh: a read error of the installed record is
// not "no record installed"; refresh answers storage_failure and writes
// nothing.
func caseRecordReadErrorRefusesRefresh(t *testing.T, root *rsa.PrivateKey) {
	deps, _, mem := newTestDeps(t)
	deps.Store = recordReadFailingStore{mem}
	refusedUnchanged(t, deps, mem, setRequest(t, root, 1, 1, setKey{version: 1, pem: serverKeyForTest(t, 1).pem}), string(errs.ErrCodeStorageFailure))
}

// caseRefusesARetiredVersionComingBack: a version the installed set no
// longer names cannot return with another key. New versions only grow on the
// server, so an entry not in the installed record must be above its highest
// version.
func caseRefusesARetiredVersionComingBack(t *testing.T, root *rsa.PrivateKey) {
	deps, _, store := newTestDeps(t)
	k1, k2, k3 := serverKeyForTest(t, 1), serverKeyForTest(t, 2), serverKeyForTest(t, 3)
	refreshOK(t, deps, setRequest(t, root, 1, 2, setKey{version: 1, pem: k1.pem}, setKey{version: 2, pem: k2.pem}))
	refreshOK(t, deps, setRequest(t, root, 2, 2, setKey{version: 2, pem: k2.pem}))

	refusedUnchanged(t, deps, store, setRequest(t, root, 3, 2, setKey{version: 1, pem: k3.pem}, setKey{version: 2, pem: k2.pem}), string(errs.ErrCodeCryptoFailure))
	if _, err := resolve(t, store, 1); !errors.Is(err, keychain.ErrServerKeyVersionNotFound) {
		t.Fatalf("v1 err = %v, want version not found", err)
	}
}

// caseAcceptsASkipAhead: a newer set may add several versions above the
// installed ones at once.
func caseAcceptsASkipAhead(t *testing.T, root *rsa.PrivateKey) {
	deps, _, store := newTestDeps(t)
	k1, k2, k3 := serverKeyForTest(t, 1), serverKeyForTest(t, 2), serverKeyForTest(t, 3)
	refreshOK(t, deps, setRequest(t, root, 1, 1, setKey{version: 1, pem: k1.pem}))
	data := refreshOK(t, deps, setRequest(t, root, 2, 3, setKey{version: 2, pem: k2.pem}, setKey{version: 3, pem: k3.pem}))
	if !reflect.DeepEqual(data.UpdatedVersions, []uint{2, 3}) || data.ActiveVersion != 3 {
		t.Fatalf("response %+v", data)
	}
	if got, err := resolve(t, store, 0); err != nil || got != k3.pem {
		t.Fatalf("v0 = %q, %v; want v3", got, err)
	}
}
