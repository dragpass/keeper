package keychain

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dragpass/keeper/config"
)

func builtInServerKeyPEM(t *testing.T) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(serverPubKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// With no set record, version 0 and version 1 resolve to the v1 slot that
// bootstrap seeds from the built-in key, with no window; nothing else
// resolves.
func TestResolveServerPublicKeyWithoutARecordUsesTheV1Slot(t *testing.T) {
	store := NewMemorySecretStore()
	if err := EnsureServerPublicKey(store, discardLogger{}); err != nil {
		t.Fatal(err)
	}
	want := builtInServerKeyPEM(t)
	far := time.Unix(1<<40, 0)
	for _, version := range []uint{0, 1} {
		got, err := ResolveServerPublicKey(store, version, far)
		if err != nil || got != want {
			t.Fatalf("v%d = %q, %v; want the seeded v1 key", version, got, err)
		}
	}
	if _, err := ResolveServerPublicKey(store, 2, time.Now()); !errors.Is(err, ErrServerKeyVersionNotFound) {
		t.Fatalf("v2 err = %v, want ErrServerKeyVersionNotFound", err)
	}
}

// The v1 slot is not compared with the built-in key: isolated E2E stacks put
// a disposable v1 key there, and any writer of the slot has keychain access.
func TestResolveServerPublicKeyWithoutARecordUsesAReplacedV1Slot(t *testing.T) {
	store := NewMemorySecretStore()
	const other = "-----BEGIN PUBLIC KEY-----\nSTACK\n-----END PUBLIC KEY-----\n"
	if err := SaveServerPublicKeyForVersion(store, 1, other); err != nil {
		t.Fatal(err)
	}
	if got, err := ResolveServerPublicKey(store, 0, time.Now()); err != nil || got != other {
		t.Fatalf("v0 = %q, %v; want the slot's key", got, err)
	}
}

func TestResolveServerPublicKeyWithoutARecordOrV1SlotIsNotFound(t *testing.T) {
	store := NewMemorySecretStore()
	for _, version := range []uint{0, 1} {
		if _, err := ResolveServerPublicKey(store, version, time.Now()); !errors.Is(err, ErrServerKeyVersionNotFound) {
			t.Fatalf("v%d err = %v, want ErrServerKeyVersionNotFound", version, err)
		}
	}
}

// Bootstrap seeds v1 only when there is no record and no v1 slot, and never
// writes the legacy active pointer.
func TestEnsureServerPublicKeySeedsOnlyAnEmptyV1Slot(t *testing.T) {
	store := NewMemorySecretStore()
	if err := EnsureServerPublicKey(store, discardLogger{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := GetServerPublicKeyByVersion(store, 1); got != builtInServerKeyPEM(t) {
		t.Fatalf("v1 slot = %q, want the built-in key", got)
	}
	if _, err := store.Get(config.Service, config.DragPassServerPublicKeyActiveVersion); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("bootstrap wrote the legacy active pointer: %v", err)
	}

	replaced := NewMemorySecretStore()
	const other = "-----BEGIN PUBLIC KEY-----\nSTACK\n-----END PUBLIC KEY-----\n"
	if err := SaveServerPublicKeyForVersion(replaced, 1, other); err != nil {
		t.Fatal(err)
	}
	if err := EnsureServerPublicKey(replaced, discardLogger{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := GetServerPublicKeyByVersion(replaced, 1); got != other {
		t.Fatalf("bootstrap overwrote the v1 slot: %q", got)
	}
}

// installRecordForTest writes PEM slots and a record naming them, as a
// refresh does. Each key is {version, pem}; window applies to all.
func installRecordForTest(t *testing.T, store SecretStore, sequence uint64, active uint, notBefore, notAfter int64, pems map[uint]string) ServerKeySetRecord {
	t.Helper()
	rec := ServerKeySetRecord{Format: ServerKeySetRecordFormat, Sequence: sequence, PayloadSHA256: PEMSHA256("payload"), ActiveVersion: active}
	for v := uint(1); v <= 8; v++ {
		pem, ok := pems[v]
		if !ok {
			continue
		}
		if err := SaveServerPublicKeyForVersion(store, v, pem); err != nil {
			t.Fatal(err)
		}
		rec.Keys = append(rec.Keys, ServerKeySetRecordEntry{Version: v, PEMSHA256: PEMSHA256(pem), NotBefore: notBefore, NotAfter: notAfter})
	}
	if err := SaveServerKeySetRecord(store, rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

const (
	testPEM1 = "-----BEGIN PUBLIC KEY-----\nONE\n-----END PUBLIC KEY-----\n"
	testPEM2 = "-----BEGIN PUBLIC KEY-----\nTWO\n-----END PUBLIC KEY-----\n"
	testPEM3 = "-----BEGIN PUBLIC KEY-----\nTHREE\n-----END PUBLIC KEY-----\n"
)

// K10 (lv174 #2): an entry is usable only within its window, with five
// minutes of skew either side, for version 0 and an explicit version alike.
func TestResolveServerPublicKeyEnforcesTheWindow(t *testing.T) {
	store := NewMemorySecretStore()
	const notBefore, notAfter = 1_800_000_000, 1_800_100_000
	installRecordForTest(t, store, 1, 2, notBefore, notAfter, map[uint]string{2: testPEM2})
	skew := int64(ServerKeyClockSkew / time.Second)
	cases := []struct {
		name string
		at   int64
		ok   bool
	}{
		{"before not_before minus skew", notBefore - skew - 1, false},
		{"at not_before minus skew", notBefore - skew, true},
		{"inside", notBefore + 1000, true},
		{"at not_after plus skew", notAfter + skew, true},
		{"after not_after plus skew", notAfter + skew + 1, false},
	}
	for _, c := range cases {
		for _, version := range []uint{0, 2} {
			got, err := ResolveServerPublicKey(store, version, time.Unix(c.at, 0))
			if c.ok && (err != nil || got != testPEM2) {
				t.Fatalf("%s, v%d: %q, %v; want v2", c.name, version, got, err)
			}
			if !c.ok {
				if !errors.Is(err, ErrServerKeyNotValidAtThisTime) {
					t.Fatalf("%s, v%d: err = %v, want ErrServerKeyNotValidAtThisTime", c.name, version, err)
				}
				if err.Error() != "server public key not valid at this time" {
					t.Fatalf("message %q", err.Error())
				}
			}
		}
	}
}

// K11 (lv174 #4): a version the installed set does not name is not found,
// even while its slot is still there.
func TestResolveServerPublicKeyRefusesAVersionTheSetDoesNotName(t *testing.T) {
	store := NewMemorySecretStore()
	if err := SaveServerPublicKeyForVersion(store, 1, testPEM1); err != nil {
		t.Fatal(err)
	}
	installRecordForTest(t, store, 2, 2, 1, 1<<40, map[uint]string{2: testPEM2})
	if _, err := ResolveServerPublicKey(store, 1, time.Now()); !errors.Is(err, ErrServerKeyVersionNotFound) {
		t.Fatalf("v1 err = %v, want ErrServerKeyVersionNotFound", err)
	}
}

// K12: a slot that does not hash to its entry, or is gone, fails closed.
func TestResolveServerPublicKeyRefusesASlotThatDoesNotMatch(t *testing.T) {
	store := NewMemorySecretStore()
	installRecordForTest(t, store, 1, 2, 1, 1<<40, map[uint]string{1: testPEM1, 2: testPEM2})
	if err := SaveServerPublicKeyForVersion(store, 2, testPEM3); err != nil {
		t.Fatal(err)
	}
	for _, version := range []uint{0, 2} {
		if _, err := ResolveServerPublicKey(store, version, time.Now()); !errors.Is(err, ErrServerKeySlotMismatch) {
			t.Fatalf("v%d err = %v, want ErrServerKeySlotMismatch", version, err)
		}
	}
	if err := DeleteServerPublicKeyForVersion(store, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveServerPublicKey(store, 1, time.Now()); !errors.Is(err, ErrServerKeySlotMismatch) {
		t.Fatalf("missing slot err = %v, want ErrServerKeySlotMismatch", err)
	}
}

// K13: the legacy active pointer is never consulted.
func TestResolveServerPublicKeyIgnoresTheLegacyActivePointer(t *testing.T) {
	store := NewMemorySecretStore()
	installRecordForTest(t, store, 1, 3, 1, 1<<40, map[uint]string{1: testPEM1, 3: testPEM3})
	if err := store.Set(config.Service, config.DragPassServerPublicKeyActiveVersion, "1"); err != nil {
		t.Fatal(err)
	}
	if got, err := ResolveServerPublicKey(store, 0, time.Now()); err != nil || got != testPEM3 {
		t.Fatalf("v0 = %q, %v; want the record's active v3", got, err)
	}
}

// K16: the record of a full set stays well under the smallest platform item
// limit, and a record that does not parse strictly fails every use closed.
func TestServerKeySetRecordSizeAndCorruption(t *testing.T) {
	store := NewMemorySecretStore()
	pems := map[uint]string{}
	for v := uint(1); v <= 8; v++ {
		pems[v] = testPEM1
	}
	installRecordForTest(t, store, 1<<62, 8, 1<<40, 1<<41, pems)
	raw, err := store.Get(config.Service, config.DragPassServerPublicKeySetRecord)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) >= 2048 {
		t.Fatalf("8-entry record is %d bytes, want under 2048", len(raw))
	}

	corrupt := map[string]string{
		"not JSON":       "{",
		"unknown field":  strings.Replace(raw, `"format"`, `"extra":1,"format"`, 1),
		"trailing data":  raw + " {}",
		"wrong format":   strings.Replace(raw, ServerKeySetRecordFormat, "dragpass-server-key-set-record-v0", 1),
		"active missing": strings.Replace(raw, `"active_version":8`, `"active_version":9`, 1),
		"bad hash":       strings.Replace(raw, `"payload_sha256":"`, `"payload_sha256":"X`, 1),
	}
	for name, value := range corrupt {
		if value == raw {
			t.Fatalf("%s: mutation did not apply", name)
		}
		if err := store.Set(config.Service, config.DragPassServerPublicKeySetRecord, value); err != nil {
			t.Fatal(err)
		}
		for _, version := range []uint{0, 1} {
			if _, err := ResolveServerPublicKey(store, version, time.Unix(1<<40+1, 0)); !errors.Is(err, ErrServerKeySetRecordCorrupt) {
				t.Fatalf("%s, v%d: err = %v, want ErrServerKeySetRecordCorrupt", name, version, err)
			}
		}
	}
}

// recordReadFailingStore fails every read of the set record with an error
// that is not ErrSecretNotFound, as a locked or unavailable keychain does.
type recordReadFailingStore struct{ *MemorySecretStore }

func (s recordReadFailingStore) Get(service, account string) (string, error) {
	if account == config.DragPassServerPublicKeySetRecord {
		return "", errors.New("keychain unavailable")
	}
	return s.MemorySecretStore.Get(service, account)
}

// A read error is not "no record": the resolver fails closed instead of
// falling back to the v1 slot.
func TestResolveServerPublicKeyFailsClosedWhenTheRecordCannotBeRead(t *testing.T) {
	store := recordReadFailingStore{NewMemorySecretStore()}
	if err := SaveServerPublicKeyForVersion(store, 1, testPEM1); err != nil {
		t.Fatal(err)
	}
	for _, version := range []uint{0, 1} {
		got, err := ResolveServerPublicKey(store, version, time.Now())
		if err == nil || errors.Is(err, ErrServerKeyVersionNotFound) || got != "" {
			t.Fatalf("v%d = %q, %v; want a read error", version, got, err)
		}
	}
}

// Bootstrap decides and seeds under the keychain process lock, so it cannot
// seed v1 between another process's set install steps. Here an installer
// holds the lock while bootstrap starts and writes a record that omits v1;
// bootstrap must see that record and leave the v1 slot empty.
func TestEnsureServerPublicKeyWaitsForAnInstallInProgress(t *testing.T) {
	store := NewMemorySecretStore()
	started := make(chan struct{})
	done := make(chan error, 1)
	if err := WithKeychainProcessLock(store, func() error {
		go func() {
			close(started)
			done <- EnsureServerPublicKey(store, discardLogger{})
		}()
		<-started
		time.Sleep(100 * time.Millisecond)
		installRecordForTest(t, store, 1, 2, 1, 1<<40, map[uint]string{2: testPEM2})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := GetServerPublicKeyByVersion(store, 1); err == nil {
		t.Fatal("bootstrap seeded v1 while a set was being installed")
	}
}
