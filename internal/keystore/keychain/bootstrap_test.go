// Tests server public-key bootstrap and idempotency.
package keychain

import (
	"strings"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
)

func TestEnsureServerPublicKey_FirstRun(t *testing.T) {
	// A memory store: bootstrap takes the keychain process lock, whose file
	// lock is taken only for the platform keyring and lives in the user's
	// real config directory.
	store := NewMemorySecretStore()

	err := EnsureServerPublicKey(store, discardLogger{})
	if err != nil {
		t.Fatalf("EnsureServerPublicKey() error = %v", err)
	}

	key, err := ResolveServerPublicKey(store, 0, time.Now())
	if err != nil {
		t.Fatalf("ResolveServerPublicKey() error = %v", err)
	}

	if !strings.Contains(key, "PUBLIC KEY") {
		t.Error("server public key should be in PEM format")
	}
}

func TestEnsureServerPublicKey_Idempotent(t *testing.T) {
	// A memory store: bootstrap takes the keychain process lock, whose file
	// lock is taken only for the platform keyring and lives in the user's
	// real config directory.
	store := NewMemorySecretStore()

	log := discardLogger{}
	// First call
	_ = EnsureServerPublicKey(store, log)
	key1, _ := ResolveServerPublicKey(store, 0, time.Now())

	// Second call should not overwrite
	_ = EnsureServerPublicKey(store, log)
	key2, _ := ResolveServerPublicKey(store, 0, time.Now())

	if key1 != key2 {
		t.Error("EnsureServerPublicKey should be idempotent")
	}
}

func TestEnsureServerPublicKey_ValidRSAKey(t *testing.T) {
	// A memory store: bootstrap takes the keychain process lock, whose file
	// lock is taken only for the platform keyring and lives in the user's
	// real config directory.
	store := NewMemorySecretStore()
	_ = EnsureServerPublicKey(store, discardLogger{})

	key, _ := ResolveServerPublicKey(store, 0, time.Now())

	// Should be parseable as an RSA public key
	pub, err := cryptotest.ParsePublicKey(key)
	if err != nil {
		t.Fatalf("server public key is not a valid RSA key: %v", err)
	}

	if pub.N.BitLen() < 2048 {
		t.Errorf("server public key size = %d bits, want >= 2048", pub.N.BitLen())
	}
}
