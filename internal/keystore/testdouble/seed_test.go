package testdouble

import (
	"testing"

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

// A seeded device-wrapped DEK is the one keychain reads, with or without a
// device key in the store, a second seed replaces the first, and no other
// slot is written.
func TestSeedPersonalDeviceWrappedDEK_IsTheWrapKeychainReads(t *testing.T) {
	s := NewMemorySecretStore()
	for _, wrapped := range []string{"first-wrap", "second-wrap"} {
		if err := SeedPersonalDeviceWrappedDEK(s, wrapped); err != nil {
			t.Fatalf("SeedPersonalDeviceWrappedDEK(%q): %v", wrapped, err)
		}
		got, err := keychain.GetPersonalDeviceWrappedDEK(s)
		if err != nil || got != wrapped {
			t.Fatalf("GetPersonalDeviceWrappedDEK after seeding %q = %q, %v", wrapped, got, err)
		}
	}
	if s.Size() != 1 {
		t.Fatalf("seeding the wrapped DEK left %d entries, want 1", s.Size())
	}
}
