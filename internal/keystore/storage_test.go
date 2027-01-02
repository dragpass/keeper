// storage_test.go — keychain storage against the stores an App is built
// with (device key + identity + pending keypair + server keys + root public
// key fingerprint).
//
// The App used to carry thin wrappers over these keychain functions; they had
// no production caller and are gone, so the tests call the keychain functions
// with app.Store directly.
//
// **What this catches:**
//   - testdouble.MemorySecretStore-injected behavior diverging from
//     KeyringSecretStore.
//   - Two *App instances with their own stores not actually being
//     isolated.
//   - SaveRootPublicKeyFingerprint writing an empty fingerprint to the
//     store.
package keystore

import (
	"errors"
	"testing"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// TestApp_SaveGetDeviceKey_RoundTripWithMemoryStore: a device key
// saved into an injected testdouble.MemorySecretStore
// (NewApp(Deps{Store: ...})) round-trips on get from the same *App.
func TestApp_SaveGetDeviceKey_RoundTripWithMemoryStore(t *testing.T) {
	store := testdouble.NewMemorySecretStore()
	app := NewApp(Deps{Store: store})

	const sentinel = "ROUND_TRIP_DEVICE_KEY_VALUE"
	if err := keychain.SaveDeviceKey(app.Store, sentinel); err != nil {
		t.Fatalf("saveDeviceKey: %v", err)
	}
	if store.Size() != 1 {
		t.Fatalf("expected 1 entry in store after save, got %d", store.Size())
	}

	got, err := keychain.GetDeviceKey(app.Store)
	if err != nil {
		t.Fatalf("getDeviceKey: %v", err)
	}
	if got != sentinel {
		t.Fatalf("round-trip mismatch: want %q, got %q", sentinel, got)
	}
}

// TestApp_DeleteDeviceKey_RemovesFromMemoryStore: get after delete must
// return ErrSecretNotFound.
func TestApp_DeleteDeviceKey_RemovesFromMemoryStore(t *testing.T) {
	store := testdouble.NewMemorySecretStore()
	app := NewApp(Deps{Store: store})

	if err := keychain.SaveDeviceKey(app.Store, "v"); err != nil {
		t.Fatalf("saveDeviceKey: %v", err)
	}
	if err := keychain.DeleteDeviceKey(app.Store); err != nil {
		t.Fatalf("deleteDeviceKey: %v", err)
	}
	if store.Size() != 0 {
		t.Fatalf("expected 0 entries after delete, got %d", store.Size())
	}

	_, err := keychain.GetDeviceKey(app.Store)
	if !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound after delete, got %v", err)
	}
}

// TestApp_PromotePendingKeypair_MovesEntriesInMemoryStore: the pending
// keypair moves to active and the pending entries are removed.
// Regression guard for the pattern where promotePendingKeypair body
// chain-calls other *App methods.
func TestApp_PromotePendingKeypair_MovesEntriesInMemoryStore(t *testing.T) {
	store := testdouble.NewMemorySecretStore()
	app := NewApp(Deps{Store: store})

	pair, err := GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := keychain.StagePendingAccountKeys(app.Store, testdouble.AccountKeysOf(pair, testdouble.AccountID)); err != nil {
		t.Fatalf("StagePendingAccountKeys: %v", err)
	}
	if store.Size() != 4 {
		t.Fatalf("expected 4 pending entries, got %d", store.Size())
	}

	promoted, err := keychain.PromotePendingKeypair(app.Store)
	if err != nil {
		t.Fatalf("promotePendingKeypair: %v", err)
	}
	if !promoted {
		t.Fatalf("expected promoted=true when pending exists")
	}

	// Copied to active and pending removed → only 4 active entries remain in store.
	// The four active items and the record of the generation.
	if store.Size() != 5 {
		t.Fatalf("expected 5 entries after promotion, got %d", store.Size())
	}
	if got, err := keychain.GetPrivateKey(app.Store); err != nil || got != pair.PrivateKey {
		t.Fatalf("getPrivateKey after promote: %q err=%v", got, err)
	}
	if got, err := keychain.GetPublicKey(app.Store); err != nil || got != pair.PublicKey {
		t.Fatalf("getPublicKey after promote: %q err=%v", got, err)
	}
	if _, err := keychain.GetEncryptionPrivateKeyForUse(app.Store); err != nil {
		t.Fatalf("encryption key after promote: %v", err)
	}
	if _, err := keychain.GetPendingPrivateKey(app.Store); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("pending priv must be gone after promote, got err=%v", err)
	}
}

// TestApp_PromotePendingKeypair_NoPendingReturnsFalse: when no pending
// exists, promote returns (false, nil) — preserves existing behavior
// (login-on-another-device flow).
func TestApp_PromotePendingKeypair_NoPendingReturnsFalse(t *testing.T) {
	store := testdouble.NewMemorySecretStore()
	app := NewApp(Deps{Store: store})

	promoted, err := keychain.PromotePendingKeypair(app.Store)
	if err != nil {
		t.Fatalf("promotePendingKeypair: %v", err)
	}
	if promoted {
		t.Fatalf("expected promoted=false on empty store")
	}
}

// TestApp_SaveDeviceKey_TwoAppsAreIsolated: when two *App instances
// each get their own testdouble.MemorySecretStore, entries must stay isolated.
// Regression guard for parallel-unit-test safety — asserts that two
// apps don't share a single store.
func TestApp_SaveDeviceKey_TwoAppsAreIsolated(t *testing.T) {
	store1 := testdouble.NewMemorySecretStore()
	store2 := testdouble.NewMemorySecretStore()
	app1 := NewApp(Deps{Store: store1})
	app2 := NewApp(Deps{Store: store2})

	if err := keychain.SaveDeviceKey(app1.Store, "v1"); err != nil {
		t.Fatalf("app1.saveDeviceKey: %v", err)
	}
	if store2.Size() != 0 {
		t.Fatalf("store2 must remain empty when app1 writes, got Size()=%d", store2.Size())
	}
	if _, err := keychain.GetDeviceKey(app2.Store); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("app2 must see no entry, got err=%v", err)
	}
}

// --- Server keys helper regression guard (merged from server_keys_app_test.go) -------

// TestApp_SaveGetServerPublicKeyForVersion_RoundTrip: multi-version
// save + lookup must be isolated by distinct account keys.
func TestApp_SaveGetServerPublicKeyForVersion_RoundTrip(t *testing.T) {
	store := testdouble.NewMemorySecretStore()
	app := NewApp(Deps{Store: store})

	const pemV1 = "-----BEGIN PUBLIC KEY-----\nV1-PEM\n-----END PUBLIC KEY-----"
	const pemV2 = "-----BEGIN PUBLIC KEY-----\nV2-PEM\n-----END PUBLIC KEY-----"
	if err := keychain.SaveServerPublicKeyForVersion(app.Store, 1, pemV1); err != nil {
		t.Fatalf("saveServerPublicKeyForVersion v1: %v", err)
	}
	if err := keychain.SaveServerPublicKeyForVersion(app.Store, 2, pemV2); err != nil {
		t.Fatalf("saveServerPublicKeyForVersion v2: %v", err)
	}
	if store.Size() != 2 {
		t.Fatalf("expected 2 entries (v1+v2), got %d", store.Size())
	}

	got1, err := keychain.GetServerPublicKeyByVersion(app.Store, 1)
	if err != nil || got1 != pemV1 {
		t.Fatalf("v1 round-trip mismatch: got=%q err=%v", got1, err)
	}
	got2, err := keychain.GetServerPublicKeyByVersion(app.Store, 2)
	if err != nil || got2 != pemV2 {
		t.Fatalf("v2 round-trip mismatch: got=%q err=%v", got2, err)
	}
}

// TestApp_GetServerPublicKeyByVersion_NotFound: missing version must
// return the sentinel error.
func TestApp_GetServerPublicKeyByVersion_NotFound(t *testing.T) {
	app := NewApp(Deps{Store: testdouble.NewMemorySecretStore()})

	_, err := keychain.GetServerPublicKeyByVersion(app.Store, 99)
	if !errors.Is(err, ErrServerKeyVersionNotFound) {
		t.Fatalf("expected ErrServerKeyVersionNotFound, got %v", err)
	}
}

// TestApp_SaveRootPublicKeyFingerprint_EmptyIsNoop: an empty
// fingerprint must not be written to the store (preserves the
// TOFU-pin-not-set environment).
func TestApp_SaveRootPublicKeyFingerprint_EmptyIsNoop(t *testing.T) {
	store := testdouble.NewMemorySecretStore()
	app := NewApp(Deps{Store: store})

	if err := keychain.SaveRootPublicKeyFingerprint(app.Store, ""); err != nil {
		t.Fatalf("save empty fp must succeed (no-op), got %v", err)
	}
	if store.Size() != 0 {
		t.Fatalf("empty fp must not write to store, got Size()=%d", store.Size())
	}

	const fp = "sha256:abc123"
	if err := keychain.SaveRootPublicKeyFingerprint(app.Store, fp); err != nil {
		t.Fatalf("save real fp: %v", err)
	}
	got, err := app.Store.Get(config.Service, config.DragPassServerRootPublicKeyFingerprint)
	if err != nil || got != fp {
		t.Fatalf("fp round-trip: got=%q err=%v", got, err)
	}
}
