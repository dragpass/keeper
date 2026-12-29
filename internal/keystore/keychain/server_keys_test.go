// Tests multi-version server public-key storage and active-key selection.
package keychain

import (
	"testing"
	"time"

	"github.com/dragpass/keeper/config"
)

func resetServerKeySlots(t *testing.T, store SecretStore) {
	t.Helper()
	for version := uint(1); version <= 3; version++ {
		_ = store.Delete(config.Service, versionedServerKeyAccount(version))
	}
	_ = krDelete(config.Service, config.DragPassServerPublicKeySetRecord)
	_ = krDelete(config.Service, config.DragPassServerRootPublicKeyFingerprint)
}

// GetRootPublicKeyFingerprint returns the stored root fingerprint, or "" when
// none is stored. It is here, not in server_keys.go, because no release code
// reads the slot: refresh_server_keys writes it after it has compared the
// response's fingerprint with the built-in root key's.
func GetRootPublicKeyFingerprint(store SecretStore) (string, error) {
	val, err := store.Get(config.Service, config.DragPassServerRootPublicKeyFingerprint)
	if err != nil {
		// keyring's not-found can surface as various error types, so
		// normalize to an empty value.
		return "", nil
	}
	return val, nil
}

func TestSaveAndGetServerPublicKeyByVersion(t *testing.T) {
	store := defaultKeyringStore()
	resetServerKeySlots(t, store)

	pemV1 := "-----BEGIN PUBLIC KEY-----\nFAKE-V1\n-----END PUBLIC KEY-----\n"
	pemV2 := "-----BEGIN PUBLIC KEY-----\nFAKE-V2\n-----END PUBLIC KEY-----\n"

	if err := SaveServerPublicKeyForVersion(store, 1, pemV1); err != nil {
		t.Fatalf("save v1: %v", err)
	}
	if err := SaveServerPublicKeyForVersion(store, 2, pemV2); err != nil {
		t.Fatalf("save v2: %v", err)
	}

	got1, err := GetServerPublicKeyByVersion(store, 1)
	if err != nil || got1 != pemV1 {
		t.Fatalf("get v1 = %q err=%v, want %q", got1, err, pemV1)
	}
	got2, err := GetServerPublicKeyByVersion(store, 2)
	if err != nil || got2 != pemV2 {
		t.Fatalf("get v2 = %q err=%v, want %q", got2, err, pemV2)
	}
}

func TestSaveServerPublicKeyForVersion_Rejects(t *testing.T) {
	store := defaultKeyringStore()
	if err := SaveServerPublicKeyForVersion(store, 0, "x"); err == nil {
		t.Errorf("v=0 should be rejected")
	}
	if err := SaveServerPublicKeyForVersion(store, 1, ""); err == nil {
		t.Errorf("empty PEM should be rejected")
	}
}

func TestGetServerPublicKeyByVersion_NotFound(t *testing.T) {
	store := defaultKeyringStore()
	resetServerKeySlots(t, store)

	if _, err := GetServerPublicKeyByVersion(store, 99); err != ErrServerKeyVersionNotFound {
		t.Errorf("v99 should return ErrServerKeyVersionNotFound, got %v", err)
	}
}

func TestRootPublicKeyFingerprint_RoundTrip(t *testing.T) {
	store := defaultKeyringStore()
	resetServerKeySlots(t, store)

	if got, _ := GetRootPublicKeyFingerprint(store); got != "" {
		t.Errorf("empty pin should return empty, got %q", got)
	}

	fp := "sha256:abcdef0123456789"
	if err := SaveRootPublicKeyFingerprint(store, fp); err != nil {
		t.Fatalf("save fingerprint: %v", err)
	}
	got, err := GetRootPublicKeyFingerprint(store)
	if err != nil || got != fp {
		t.Errorf("get fingerprint = %q err=%v, want %q", got, err, fp)
	}

	// Empty string must be a no-op.
	if err := SaveRootPublicKeyFingerprint(store, ""); err != nil {
		t.Errorf("empty save should be no-op, got %v", err)
	}
	got, _ = GetRootPublicKeyFingerprint(store)
	if got != fp {
		t.Errorf("after empty save fingerprint = %q, want unchanged %q", got, fp)
	}
}

func TestBootstrap_DoesNotOverwriteAfterRefresh(t *testing.T) {
	// A memory store, as in bootstrap_test.go: no platform file lock.
	store := NewMemorySecretStore()

	// Simulate a refresh that installed a set with v2 active and no v1.
	pemV2 := "-----BEGIN PUBLIC KEY-----\nROTATED-V2\n-----END PUBLIC KEY-----\n"
	if err := SaveServerPublicKeyForVersion(store, 2, pemV2); err != nil {
		t.Fatalf("save v2: %v", err)
	}
	now := time.Now()
	if err := SaveServerKeySetRecord(store, ServerKeySetRecord{
		Format: ServerKeySetRecordFormat, Sequence: 2, PayloadSHA256: PEMSHA256("payload"), ActiveVersion: 2,
		Keys: []ServerKeySetRecordEntry{{Version: 2, PEMSHA256: PEMSHA256(pemV2), NotBefore: now.Add(-time.Hour).Unix(), NotAfter: now.Add(time.Hour).Unix()}},
	}); err != nil {
		t.Fatalf("save record: %v", err)
	}
	// Second boot: bootstrap must not seed v1 next to the installed set.
	if err := EnsureServerPublicKey(store, discardLogger{}); err != nil {
		t.Fatalf("EnsureServerPublicKey: %v", err)
	}
	if _, err := GetServerPublicKeyByVersion(store, 1); err == nil {
		t.Error("bootstrap seeded v1 next to an installed set")
	}
	got, err := ResolveServerPublicKey(store, 0, now)
	if err != nil || got != pemV2 {
		t.Errorf("v0 = %q, %v; want the installed active v2", got, err)
	}
}
