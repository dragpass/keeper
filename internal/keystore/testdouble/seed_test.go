package testdouble

import (
	"errors"
	"testing"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/keychain"
)

// A seeded device key is the one keychain reads, a second seed replaces the
// first, and no other slot is written.
func TestSeedDeviceKey_IsTheKeyKeychainReads(t *testing.T) {
	s := NewMemorySecretStore()
	for _, key := range []string{"first-device-key", "second-device-key"} {
		if err := SeedDeviceKey(s, key); err != nil {
			t.Fatalf("SeedDeviceKey(%q): %v", key, err)
		}
		got, err := keychain.GetDeviceKey(s)
		if err != nil || got != key {
			t.Fatalf("GetDeviceKey after seeding %q = %q, %v", key, got, err)
		}
	}
	if s.Size() != 1 {
		t.Fatalf("seeding the device key left %d entries, want 1", s.Size())
	}
}

// A seeded device-wrapped DEK is the one keychain reads, a second seed
// replaces the first, and only the device key and the wrap are stored.
func TestSeedPersonalDeviceWrappedDEK_IsTheWrapKeychainReads(t *testing.T) {
	s := NewMemorySecretStore()
	if err := SeedDeviceKey(s, "device-key"); err != nil {
		t.Fatalf("SeedDeviceKey: %v", err)
	}
	for _, wrapped := range []string{"first-wrap", "second-wrap"} {
		if err := SeedPersonalDeviceWrappedDEK(s, wrapped); err != nil {
			t.Fatalf("SeedPersonalDeviceWrappedDEK(%q): %v", wrapped, err)
		}
		got, err := keychain.GetPersonalDeviceWrappedDEK(s)
		if err != nil || got != wrapped {
			t.Fatalf("GetPersonalDeviceWrappedDEK after seeding %q = %q, %v", wrapped, got, err)
		}
	}
	if s.Size() != 2 {
		t.Fatalf("seeding the device key and the wrapped DEK left %d entries, want 2", s.Size())
	}
}

// Without a device key no wrap is stored, as with the release writer.
func TestSeedPersonalDeviceWrappedDEK_RefusesWithoutADeviceKey(t *testing.T) {
	s := NewMemorySecretStore()
	if err := SeedPersonalDeviceWrappedDEK(s, "wrap"); !errors.Is(err, keychain.ErrNoDeviceKey) {
		t.Fatalf("SeedPersonalDeviceWrappedDEK without a device key: err = %v", err)
	}
	if s.Size() != 0 {
		t.Fatalf("a refused seed left %d entries", s.Size())
	}
}

// Seeding a wrap drops the stored provenance, as every release write of the
// slot does: the proof was given for the wrap that was there before.
func TestSeedPersonalDeviceWrappedDEK_InvalidatesTheProvenance(t *testing.T) {
	s := NewMemorySecretStore()
	if err := SeedDeviceKey(s, "device-key"); err != nil {
		t.Fatalf("SeedDeviceKey: %v", err)
	}
	if err := s.Set(config.Service, "personal_dek_provenance_v1", "proof"); err != nil {
		t.Fatal(err)
	}
	if err := SeedPersonalDeviceWrappedDEK(s, "wrap"); err != nil {
		t.Fatalf("SeedPersonalDeviceWrappedDEK: %v", err)
	}
	if _, err := s.Get(config.Service, "personal_dek_provenance_v1"); !errors.Is(err, keychain.ErrSecretNotFound) {
		t.Fatalf("the provenance slot after a seed: err = %v", err)
	}
}
