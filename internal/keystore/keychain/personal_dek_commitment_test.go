package keychain

import (
	"bytes"
	"errors"
	"testing"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
)

var trueDEK, otherDEK = bytes.Repeat([]byte{0x51}, 32), bytes.Repeat([]byte{0x52}, 32)

// setCommitment leaves the record of a finished signup or recovery.
func setCommitment(t *testing.T, store SecretStore, accountID string, dek []byte) {
	t.Helper()
	if err := writePersonalDEKCommitment(store, config.PersonalDEKCommitment,
		personalDEKCommitment{Version: 1, AccountID: accountID, Commitment: PersonalDEKCommitment(accountID, dek)}); err != nil {
		t.Fatal(err)
	}
}

func commitmentOf(t *testing.T, store SecretStore, accountID string) string {
	t.Helper()
	value, err := GetPersonalDEKCommitment(store, accountID)
	if errors.Is(err, ErrSecretNotFound) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func acceptFor(store SecretStore, keys AccountKeys) error {
	_, _, err := AcceptSessionCode(store, func(privateKeyPEM string) (string, bool) {
		return "code", privateKeyPEM == keys.EncryptionPrivateKey
	})
	return err
}

// Whatever write a promotion stops at, the staged slot is there until the
// commitment belongs to the active keys, and the next promotion finishes it.
func TestAStoppedRecoveryPromotionFinishesTheCommitment(t *testing.T) {
	for written := 0; written <= AccountKeyPromotionWrites+2; written++ {
		old, staged := newTestAccountKeys(t), newTestAccountKeys(t)
		store := NewMemorySecretStore()
		if err := activeAccountKeys.write(store, old, nil); err != nil {
			t.Fatal(err)
		}
		setCommitment(t, store, old.AccountID, otherDEK)
		if err := errors.Join(StagePendingRecoveryKeypair(store, staged),
			StagePendingRecoveryDEKCommitment(store, staged.AccountID, staged.SigningPublicKey, PersonalDEKCommitment(staged.AccountID, trueDEK))); err != nil {
			t.Fatal(err)
		}
		// Four key items, the commitment, the session code.
		err := acceptFor(&writeLimitStore{MemorySecretStore: store, allowed: written}, staged)
		if finished := written == AccountKeyPromotionWrites+2; finished != (err == nil) {
			t.Fatalf("after %d writes: %v", written, err)
		}
		present, readErr := HasPendingRecoveryKeypair(store)
		if readErr != nil || present != (err != nil) {
			t.Fatalf("after %d writes: staged slot present = %v, %v", written, present, readErr)
		}
		if err != nil {
			if err := acceptFor(store, staged); err != nil {
				t.Fatalf("after %d writes: the repeated promotion: %v", written, err)
			}
		}
		if commitmentOf(t, store, staged.AccountID) != PersonalDEKCommitment(staged.AccountID, trueDEK) {
			t.Fatalf("after %d writes: the recovered commitment is not the active one", written)
		}
		if _, err := store.Get(config.Service, config.PendingRecoveryPersonalDEKCommitment); !errors.Is(err, ErrSecretNotFound) {
			t.Fatalf("after %d writes: the staged commitment stayed: %v", written, err)
		}
	}
}

// A value staged for other keys is never made active. A recovery without one
// leaves none; a rotation, which has none, changes nothing.
func TestPromotionTakesOnlyTheCommitmentStagedWithItsKeys(t *testing.T) {
	foreign := newTestAccountKeys(t)
	for name, c := range map[string]struct {
		stage     func(SecretStore, AccountKeys) error
		stageDEK  func(SecretStore, string, string, string) error
		wantOwned bool
	}{
		"a recovery": {StagePendingRecoveryKeypair, StagePendingRecoveryDEKCommitment, false},
		"a rotation": {StagePendingAccountKeys, StagePendingSignupDEKCommitment, true},
	} {
		for _, leftover := range []bool{false, true} {
			store, old, staged := NewMemorySecretStore(), newTestAccountKeys(t), newTestAccountKeys(t)
			if err := errors.Join(activeAccountKeys.write(store, old, nil), c.stage(store, staged)); err != nil {
				t.Fatal(err)
			}
			setCommitment(t, store, old.AccountID, trueDEK)
			if leftover {
				if err := c.stageDEK(store, staged.AccountID, foreign.SigningPublicKey, PersonalDEKCommitment(staged.AccountID, otherDEK)); err != nil {
					t.Fatal(err)
				}
			}
			if err := acceptFor(store, staged); err != nil {
				t.Fatal(err)
			}
			want := ""
			if c.wantOwned {
				want = PersonalDEKCommitment(old.AccountID, trueDEK)
			}
			if got := commitmentOf(t, store, staged.AccountID); got != want {
				t.Errorf("%s (leftover %v): commitment %q, want %q", name, leftover, got, want)
			}
		}
	}
}

func TestPersonalDEKCommitmentReads(t *testing.T) {
	const account, another = "11111111-2222-4333-8444-555555555555", "22222222-2222-4333-8444-555555555555"
	store := NewMemorySecretStore()
	if err := CheckPersonalDEK(store, otherDEK); err != nil {
		t.Fatalf("without a commitment: %v", err)
	}
	setCommitment(t, store, account, trueDEK)
	if err := CheckPersonalDEK(store, trueDEK); err != nil {
		t.Errorf("the account's DEK: %v", err)
	}
	if err := CheckPersonalDEK(store, otherDEK); !errors.Is(err, ErrPersonalDEKMismatch) {
		t.Errorf("another DEK: %v", err)
	}
	if _, err := GetPersonalDEKCommitment(store, another); !errors.Is(err, ErrSecretNotFound) {
		t.Errorf("another account: %v", err)
	}
	if PersonalDEKCommitment(account, trueDEK) == PersonalDEKCommitment(another, trueDEK) {
		t.Error("the commitment does not name the account")
	}
	for name, raw := range map[string]string{
		"no JSON":          "x",
		"another version":  `{"v":2,"account_id":"` + account + `","commitment":"` + PersonalDEKCommitment(account, trueDEK) + `"}`,
		"no account":       `{"v":1,"account_id":"","commitment":"` + PersonalDEKCommitment(account, trueDEK) + `"}`,
		"a short value":    `{"v":1,"account_id":"` + account + `","commitment":"ab"}`,
		"an unknown field": `{"v":1,"account_id":"` + account + `","commitment":"` + PersonalDEKCommitment(account, trueDEK) + `","x":1}`,
	} {
		if err := store.Set(config.Service, config.PersonalDEKCommitment, raw); err != nil {
			t.Fatal(err)
		}
		if err := CheckPersonalDEK(store, trueDEK); err == nil || errors.Is(err, ErrSecretNotFound) {
			t.Errorf("%s: %v, want an error that is not absence", name, err)
		}
	}
}

// The keyring read has the same hole as the bundle: who writes the slot could
// pass a key made from the public one off as the account's.
func TestAForgedPrivateKeyInTheKeyringIsRefused(t *testing.T) {
	keys := newTestAccountKeys(t)
	store := NewMemorySecretStore()
	for name, item := range map[string][2]string{
		"signing":    {config.DragPassKeeperPrivateKey, keys.SigningPublicKey},
		"encryption": {config.DragPassKeeperEncryptionPrivateKey, keys.EncryptionPublicKey},
	} {
		if err := activeAccountKeys.write(store, keys, nil); err != nil {
			t.Fatal(err)
		}
		if err := store.Set(config.Service, item[0], cryptotest.ForgedPrivateKeyPEM(t, item[1], 3)); err != nil {
			t.Fatal(err)
		}
		read := GetSigningPrivateKeyForUse
		if name == "encryption" {
			read = GetEncryptionPrivateKeyForUse
		}
		if value, err := read(store); err == nil || value != "" {
			t.Errorf("%s: a forged private key was read for use", name)
		}
	}
}
