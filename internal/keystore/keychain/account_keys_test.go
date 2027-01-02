package keychain

import (
	"encoding/base64"
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

const accountKeysTestAccount = "11111111-2222-4333-8444-555555555555"

func newTestAccountKeys(t *testing.T) AccountKeys {
	t.Helper()
	signing, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	encryption, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.AccountSigningKey.ParsePrivate(signing.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := crypto.SignData(key, proto.AccountEncryptionKeyCanonical(accountKeysTestAccount,
		crypto.AccountKeyFingerprint([]byte(signing.PublicKey)),
		crypto.AccountKeyFingerprint([]byte(encryption.PublicKey)), string(crypto.AccountEncryptionKey.Algorithm())))
	if err != nil {
		t.Fatal(err)
	}
	return AccountKeys{
		AccountID:         accountKeysTestAccount,
		SigningPrivateKey: signing.PrivateKey, SigningPublicKey: signing.PublicKey,
		EncryptionPrivateKey: encryption.PrivateKey, EncryptionPublicKey: encryption.PublicKey,
		EncryptionKeySignature: base64.StdEncoding.EncodeToString(signature),
	}
}

// writeLimitStore fails every write after the first allowed ones, as a
// keyring that locks halfway does.
type writeLimitStore struct {
	*MemorySecretStore
	allowed int
}

// generationWrites is the record a promotion writes before the active items.
const generationWrites = 1

var errWriteRefused = errors.New("write refused")

func (s *writeLimitStore) Set(service, account, value string) error {
	if s.allowed == 0 {
		return errWriteRefused
	}
	s.allowed--
	return s.MemorySecretStore.Set(service, account, value)
}

func activeSet(t *testing.T, store SecretStore) (AccountKeys, bool) {
	t.Helper()
	keys, ok, err := activeAccountKeys.read(store)
	if err != nil {
		t.Fatal(err)
	}
	return keys, ok
}

// activeUse reports which generation the active signing and encryption keys
// are usable of: a private key PEM, or "" when the read is refused, which it
// must be with the code that tells the client to resume.
func activeUse(t *testing.T, store SecretStore, refusal error) (signs, opens string) {
	t.Helper()
	signs, err := GetSigningPrivateKeyForUse(store)
	if err != nil && !errors.Is(err, refusal) {
		t.Fatalf("signing key read: %v, want %v", err, refusal)
	}
	opens, err = GetEncryptionPrivateKeyForUse(store)
	if err != nil && !errors.Is(err, refusal) {
		t.Fatalf("encryption key read: %v, want %v", err, refusal)
	}
	return signs, opens
}

// A promotion that stops after its record or any of its copies leaves the staged slot
// complete, never lets the two generations be used together, refuses to drop
// the staged keys, and is finished by the next one.
func TestAStoppedPromotionIsRefusedThenFinished(t *testing.T) {
	for _, slot := range []struct {
		name    string
		stage   func(SecretStore, AccountKeys) error
		promote func(SecretStore, AccountKeys) error
		discard func(SecretStore, AccountKeys) error
		refusal error
	}{
		{
			name: "rotation", stage: StagePendingAccountKeys, refusal: ErrAccountKeyRotationPending,
			promote: func(store SecretStore, _ AccountKeys) error { _, err := PromotePendingKeypair(store); return err },
			discard: func(store SecretStore, _ AccountKeys) error { _, err := RemovePendingAccountKeys(store); return err },
		},
		{
			name: "recovery", stage: StagePendingRecoveryKeypair, refusal: ErrAccountKeyStaged,
			promote: func(store SecretStore, keys AccountKeys) error {
				_, _, err := AcceptSessionCode(store, func(privateKeyPEM string) (string, bool) {
					return "code", privateKeyPEM == keys.EncryptionPrivateKey
				})
				return err
			},
			discard: func(store SecretStore, keys AccountKeys) error {
				_, err := DiscardPendingRecoveryKeypair(store, keys.SigningPublicKey)
				return err
			},
		},
	} {
		for written := 0; written <= AccountKeyPromotionWrites; written++ {
			old, staged := newTestAccountKeys(t), newTestAccountKeys(t)
			store := NewMemorySecretStore()
			if err := activeAccountKeys.write(store, old, nil); err != nil {
				t.Fatal(err)
			}
			if err := slot.stage(store, staged); err != nil {
				t.Fatal(err)
			}

			limited := &writeLimitStore{MemorySecretStore: store, allowed: generationWrites + written}
			err := slot.promote(limited, staged)
			// The rotation writes nothing after the four; the recovery's
			// next write is the session code.
			if stopped := written < AccountKeyPromotionWrites || slot.name == "recovery"; stopped != errors.Is(err, errWriteRefused) {
				t.Fatalf("%s after %d writes: %v", slot.name, written, err)
			}

			signs, opens := activeUse(t, store, slot.refusal)
			if signs != "" && opens != "" {
				sameOld := signs == old.SigningPrivateKey && opens == old.EncryptionPrivateKey
				sameNew := signs == staged.SigningPrivateKey && opens == staged.EncryptionPrivateKey
				if !sameOld && !sameNew {
					t.Fatalf("%s after %d writes: one generation signs and the other opens", slot.name, written)
				}
			}
			if partial := written < AccountKeyPromotionWrites; partial {
				// Before the first copy the active items are still the old
				// set, which the server has replaced.
				if got, complete := activeSet(t, store); complete != (written == 0) || (complete && got != old) {
					t.Fatalf("%s after %d writes: the active items read as a set: %t", slot.name, written, complete)
				}
				if signs != "" || opens != "" {
					t.Fatalf("%s after %d writes: an active key is usable", slot.name, written)
				}
				if err := slot.discard(store, staged); !errors.Is(err, slot.refusal) {
					t.Fatalf("%s after %d writes: dropping the staged keys: %v", slot.name, written, err)
				}
			}

			if written < AccountKeyPromotionWrites || slot.name == "recovery" {
				if err := slot.promote(store, staged); err != nil {
					t.Fatalf("%s after %d writes: the repeated promotion: %v", slot.name, written, err)
				}
			}
			if got, complete := activeSet(t, store); !complete || got != staged {
				t.Fatalf("%s after %d writes: the repeated promotion did not finish", slot.name, written)
			}
			for _, leftover := range []accountKeySlot{pendingAccountKeys, pendingRecoveryAccountKeys} {
				for _, name := range []string{leftover.signingPrivate, leftover.signingPublic, leftover.encryptionPrivate, leftover.encryptionPublic} {
					if _, err := store.Get(config.Service, name); !errors.Is(err, ErrSecretNotFound) {
						t.Fatalf("%s survived the promotion: %v", name, err)
					}
				}
			}
		}
	}
}

// The record that this device made the keys is written before the first active
// item. Without it nothing is copied, and the promotion can be repeated.
func TestAPromotionRecordsTheGenerationFirst(t *testing.T) {
	old, staged := newTestAccountKeys(t), newTestAccountKeys(t)
	store := NewMemorySecretStore()
	if err := activeAccountKeys.write(store, old, nil); err != nil {
		t.Fatal(err)
	}
	if err := StagePendingAccountKeys(store, staged); err != nil {
		t.Fatal(err)
	}
	before := store.Snapshot()
	if promoted, err := PromotePendingKeypair(&writeLimitStore{MemorySecretStore: store}); promoted || !errors.Is(err, errWriteRefused) {
		t.Fatalf("a promotion without its record: %t %v", promoted, err)
	}
	if !maps.Equal(before, store.Snapshot()) {
		t.Fatal("a promotion whose record was refused wrote something")
	}
	// It has not begun: the old keys are usable and the staged ones can go.
	if signs, opens := activeUse(t, store, nil); signs != old.SigningPrivateKey || opens != old.EncryptionPrivateKey {
		t.Fatal("the active keys are not usable after a promotion that did not begin")
	}
	if stopped, err := pendingAccountKeys.promotionStopped(store); err != nil || stopped {
		t.Fatalf("a promotion without its record counts as begun: %v", err)
	}

	stopped := ""
	t.Cleanup(func() { crashAt = func(string) {} })
	crashAt = func(point string) {
		if stopped != "" {
			return
		}
		stopped = point
		after := store.Snapshot()
		delete(after, config.Service+"|"+AccountKeyGenerationAccount(staged.AccountID, signingFingerprintOf(staged)))
		if !maps.Equal(before, after) {
			t.Error("something other than the record was written before the first stop")
		}
	}
	if promoted, err := PromotePendingKeypair(store); err != nil || !promoted {
		t.Fatalf("the repeated promotion: %t %v", promoted, err)
	}
	if stopped != CrashAccountKeyPromotionAfter(0) {
		t.Fatalf("the first stop is %q", stopped)
	}
	if got, complete := activeSet(t, store); !complete || got != staged {
		t.Fatal("the repeated promotion did not finish")
	}

	raw, err := store.Get(config.Service, "account-key-generation:"+staged.AccountID+":"+signingFingerprintOf(staged))
	want := `{"v":1,"account_id":"` + staged.AccountID + `","signing_fingerprint":"` + signingFingerprintOf(staged) +
		`","encryption_fingerprint":"` + crypto.AccountKeyFingerprint([]byte(staged.EncryptionPublicKey)) + `"}`
	if err != nil || raw != want {
		t.Fatalf("record = %q (%v), want %q", raw, err, want)
	}

	// Every generation is kept.
	next := newTestAccountKeys(t)
	if err := StagePendingRecoveryKeypair(store, next); err != nil {
		t.Fatal(err)
	}
	if _, _, err := AcceptSessionCode(store, func(privateKeyPEM string) (string, bool) { return "code", privateKeyPEM == next.EncryptionPrivateKey }); err != nil {
		t.Fatal(err)
	}
	for _, keys := range []AccountKeys{staged, next} {
		fingerprint, found, err := GeneratedEncryptionKey(store, keys.AccountID, signingFingerprintOf(keys))
		if err != nil || !found || fingerprint != crypto.AccountKeyFingerprint([]byte(keys.EncryptionPublicKey)) {
			t.Fatalf("a generation is not recorded: %q %t %v", fingerprint, found, err)
		}
	}
	// The one that was active from the start never went through a promotion.
	if _, found, err := GeneratedEncryptionKey(store, old.AccountID, signingFingerprintOf(old)); err != nil || found {
		t.Fatalf("a generation this test did not promote: %t %v", found, err)
	}
}

// acceptSessionCodeFor is a sign-in whose session code the server encrypted to
// keys.
func acceptSessionCodeFor(store SecretStore, keys AccountKeys) (SessionCodeAcceptance, error) {
	accepted, _, err := AcceptSessionCode(store, func(privateKeyPEM string) (string, bool) {
		return "code", privateKeyPEM == keys.EncryptionPrivateKey
	})
	return accepted, err
}

func assertActiveAndNothingStaged(t *testing.T, store SecretStore, want AccountKeys, what string) {
	t.Helper()
	if _, err := GetActivePublicKeys(store); err != nil {
		t.Fatalf("%s: active public keys: %v", what, err)
	}
	if signs, opens := activeUse(t, store, nil); signs != want.SigningPrivateKey || opens != want.EncryptionPrivateKey {
		t.Fatalf("%s: other keys are active", what)
	}
	if staged, err := StagedAccountKeypairs(store); err != nil || len(staged) != 0 {
		t.Fatalf("%s: %d staged sets are left (%v)", what, len(staged), err)
	}
}

// A record says a promotion began, and only for its own pair and only until
// that pair is active. Otherwise it would lock the active keys for good.
func TestAGenerationRecordDoesNotOutliveItsPromotion(t *testing.T) {
	type slotCase struct {
		name    string
		slot    accountKeySlot
		stage   func(SecretStore, AccountKeys) error
		discard func(SecretStore, AccountKeys) error
	}
	rotation := slotCase{"rotation", pendingAccountKeys, StagePendingAccountKeys,
		func(store SecretStore, _ AccountKeys) error { _, err := RemovePendingAccountKeys(store); return err }}
	recovery := slotCase{"recovery", pendingRecoveryAccountKeys, StagePendingRecoveryKeypair,
		func(store SecretStore, keys AccountKeys) error {
			_, err := DiscardPendingRecoveryKeypair(store, keys.SigningPublicKey)
			return err
		}}

	for _, first := range []slotCase{rotation, recovery} {
		store := NewMemorySecretStore()
		promoted, other := newTestAccountKeys(t), newTestAccountKeys(t)
		if err := first.stage(store, promoted); err != nil {
			t.Fatal(err)
		}
		if err := promoteAccountKeys(store, promoted); err != nil {
			t.Fatal(err)
		}
		// Finished, its slot not yet removed.
		if stopped, err := first.slot.promotionStopped(store); err != nil || stopped {
			t.Fatalf("%s: a finished promotion counts as stopped: %v", first.name, err)
		}
		// Another pair staged beside or over it is only staged.
		for _, next := range []slotCase{rotation, recovery} {
			if err := next.stage(store, other); err != nil {
				t.Fatalf("%s then %s: %v", first.name, next.name, err)
			}
			if stopped, err := next.slot.promotionStopped(store); err != nil || stopped {
				t.Fatalf("%s then %s: another pair counts as stopped: %v", first.name, next.name, err)
			}
			if signs, opens := activeUse(t, store, nil); signs != promoted.SigningPrivateKey || opens != promoted.EncryptionPrivateKey {
				t.Fatalf("%s then %s: the active keys are not usable", first.name, next.name)
			}
			if err := next.discard(store, other); err != nil {
				t.Fatalf("%s then %s: dropping keys that are only staged: %v", first.name, next.name, err)
			}
		}
	}

	// A crash between the last copy and the removal of the slot leaves that
	// slot behind. The next generation, promoted from the other one, takes it
	// away, or its record would read as an unfinished promotion.
	for _, leftover := range []slotCase{rotation, recovery} {
		store := NewMemorySecretStore()
		finished, next := newTestAccountKeys(t), newTestAccountKeys(t)
		if err := leftover.stage(store, finished); err != nil {
			t.Fatal(err)
		}
		if err := promoteAccountKeys(store, finished); err != nil {
			t.Fatal(err)
		}
		if leftover.name == "rotation" {
			if err := StagePendingRecoveryKeypair(store, next); err != nil {
				t.Fatal(err)
			}
			if _, err := acceptSessionCodeFor(store, next); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := StagePendingAccountKeys(store, next); err != nil {
				t.Fatal(err)
			}
			if promoted, err := PromotePendingKeypair(store); err != nil || !promoted {
				t.Fatalf("promote: %t %v", promoted, err)
			}
		}
		assertActiveAndNothingStaged(t, store, next, "a finished "+leftover.name+" left staged")
	}
}

// A recovery is the way out of a rotation that stopped: the server's key is
// then the recovered one, and the superseded keys go. The other way round, an
// old confirmation that still promotes a rotation does not lose the recovered
// keys, which the next sign-in makes active.
func TestARecoverySupersedesAStoppedRotation(t *testing.T) {
	for written := 0; written < AccountKeyPromotionWrites; written++ {
		store := NewMemorySecretStore()
		old, rotated, recovered := newTestAccountKeys(t), newTestAccountKeys(t), newTestAccountKeys(t)
		if err := activeAccountKeys.write(store, old, nil); err != nil {
			t.Fatal(err)
		}
		if err := StagePendingAccountKeys(store, rotated); err != nil {
			t.Fatal(err)
		}
		if _, err := PromotePendingKeypair(&writeLimitStore{MemorySecretStore: store, allowed: generationWrites + written}); !errors.Is(err, errWriteRefused) {
			t.Fatal(err)
		}
		if err := StagePendingRecoveryKeypair(store, recovered); err != nil {
			t.Fatalf("after %d writes: staging the recovery: %v", written, err)
		}
		if accepted, err := acceptSessionCodeFor(store, recovered); err != nil || accepted != SessionCodeAcceptedRecovery {
			t.Fatalf("after %d writes: %q %v", written, accepted, err)
		}
		assertActiveAndNothingStaged(t, store, recovered, "a recovery over a stopped rotation")

		store = NewMemorySecretStore()
		if err := activeAccountKeys.write(store, old, nil); err != nil {
			t.Fatal(err)
		}
		if err := StagePendingAccountKeys(store, rotated); err != nil {
			t.Fatal(err)
		}
		if err := StagePendingRecoveryKeypair(store, recovered); err != nil {
			t.Fatal(err)
		}
		_ = promoteAccountKeys(&writeLimitStore{MemorySecretStore: store, allowed: generationWrites + written}, recovered)
		if promoted, err := PromotePendingKeypair(store); err != nil || !promoted {
			t.Fatalf("after %d writes: promote: %t %v", written, promoted, err)
		}
		if signs, opens := activeUse(t, store, ErrAccountKeyStaged); signs != "" || opens != "" {
			t.Fatalf("after %d writes: the rotated keys are usable while the recovery is unfinished", written)
		}
		if _, err := acceptSessionCodeFor(store, recovered); err != nil {
			t.Fatal(err)
		}
		assertActiveAndNothingStaged(t, store, recovered, "a stopped recovery finished after a stale promote")
	}
}

func signingFingerprintOf(keys AccountKeys) string {
	return crypto.AccountKeyFingerprint([]byte(keys.SigningPublicKey))
}

// Keys that do not belong together leave no record that this device made them.
func TestAPromotionOfMismatchedKeysRecordsNothing(t *testing.T) {
	keys := newTestAccountKeys(t)
	keys.EncryptionKeySignature = newTestAccountKeys(t).EncryptionKeySignature
	store := NewMemorySecretStore()
	if err := promoteAccountKeys(store, keys); err == nil || store.Size() != 0 {
		t.Fatalf("mismatched keys: %v, %d items written", err, store.Size())
	}
}

func TestAnUnreadableGenerationRecordIsAnError(t *testing.T) {
	const account = accountKeysTestAccount
	signing, encryption := strings.Repeat("a", 64), strings.Repeat("b", 64)
	record := func(version, accountID, signing, encryption, rest string) string {
		return `{"v":` + version + `,"account_id":"` + accountID + `","signing_fingerprint":"` + signing + `","encryption_fingerprint":"` + encryption + `"` + rest + `}`
	}
	store := NewMemorySecretStore()
	if _, found, err := GeneratedEncryptionKey(store, account, signing); found || err != nil {
		t.Fatalf("no record: %t %v", found, err)
	}
	for name, tc := range map[string]struct {
		raw string
		ok  bool
	}{
		"the record":            {record("1", account, signing, encryption, ""), true},
		"another version":       {record("2", account, signing, encryption, ""), false},
		"another account":       {record("1", "22222222-2222-4222-8222-222222222222", signing, encryption, ""), false},
		"another signing key":   {record("1", account, encryption, encryption, ""), false},
		"a short fingerprint":   {record("1", account, signing, encryption[1:], ""), false},
		"an unknown field":      {record("1", account, signing, encryption, `,"x":1`), false},
		"trailing data":         {record("1", account, signing, encryption, "") + "{}", false},
		"no encryption key":     {`{"v":1,"account_id":"` + account + `","signing_fingerprint":"` + signing + `"}`, false},
		"text that is not JSON": {"x", false},
		"an empty record":       {"", false},
	} {
		if err := store.Set(config.Service, AccountKeyGenerationAccount(account, signing), tc.raw); err != nil {
			t.Fatal(err)
		}
		fingerprint, found, err := GeneratedEncryptionKey(store, account, signing)
		if tc.ok != (err == nil) || found != tc.ok || (tc.ok && fingerprint != encryption) {
			t.Errorf("%s: %q %t %v", name, fingerprint, found, err)
		}
	}
}

// While a promotion is unfinished, every reader that hands out an active key
// for use refuses it: also before the first copy, when the active items are the
// whole old pair, and after it, when each half still looks whole by itself.
func TestEveryReaderForUseRefusesDuringAStoppedPromotion(t *testing.T) {
	readers := map[string]func(SecretStore) error{
		"public keys":            func(store SecretStore) error { _, err := GetActivePublicKeys(store); return err },
		"signing private key":    func(store SecretStore) error { _, err := GetSigningPrivateKeyForUse(store); return err },
		"encryption private key": func(store SecretStore) error { _, err := GetEncryptionPrivateKeyForUse(store); return err },
	}
	for _, slot := range []struct {
		name    string
		stage   func(SecretStore, AccountKeys) error
		refusal error
	}{
		{"rotation", StagePendingAccountKeys, ErrAccountKeyRotationPending},
		{"recovery", StagePendingRecoveryKeypair, ErrAccountKeyStaged},
	} {
		for written := 0; written <= AccountKeyPromotionWrites; written++ {
			old, staged := newTestAccountKeys(t), newTestAccountKeys(t)
			store := NewMemorySecretStore()
			if err := activeAccountKeys.write(store, old, nil); err != nil {
				t.Fatal(err)
			}
			if err := slot.stage(store, staged); err != nil {
				t.Fatal(err)
			}
			limited := &writeLimitStore{MemorySecretStore: store, allowed: generationWrites + written}
			if err := promoteAccountKeys(limited, staged); (err == nil) != (written == AccountKeyPromotionWrites) {
				t.Fatalf("%s after %d writes: %v", slot.name, written, err)
			}
			stopped := written < AccountKeyPromotionWrites
			for name, read := range readers {
				if err := read(store); stopped != errors.Is(err, slot.refusal) || (!stopped && err != nil) {
					t.Errorf("%s after %d writes, %s: %v", slot.name, written, name, err)
				}
			}
			if !stopped {
				continue
			}
			if err := promoteAccountKeys(store, staged); err != nil {
				t.Fatal(err)
			}
			public, err := GetActivePublicKeys(store)
			if err != nil {
				t.Fatalf("%s after %d writes, finished: %v", slot.name, written, err)
			}
			if err := encryptionPrivateKeyMatches(staged.EncryptionPrivateKey, public.Encryption); err != nil {
				t.Errorf("%s after %d writes, finished: the active encryption key is not the staged one", slot.name, written)
			}
			if signs, opens := activeUse(t, store, nil); signs != staged.SigningPrivateKey || opens != staged.EncryptionPrivateKey {
				t.Errorf("%s after %d writes, finished: the staged keys are not the active ones", slot.name, written)
			}
		}
	}
}

// A staged slot whose promotion stopped is the only complete set of keys on
// the device, and the server already holds them. Staging another set over it
// is refused from the promotion's record on, and after its last copy no more.
func TestStagingDoesNotReplaceAHalfPromotedSlot(t *testing.T) {
	for _, slot := range []struct {
		name    string
		keys    accountKeySlot
		stage   func(SecretStore, AccountKeys) error
		refusal error
	}{
		{"signup or rotation", pendingAccountKeys, StagePendingAccountKeys, ErrAccountKeyRotationPending},
		{"recovery", pendingRecoveryAccountKeys, StagePendingRecoveryKeypair, ErrAccountKeyStaged},
	} {
		for _, withActive := range []bool{false, true} {
			for written := 0; written <= AccountKeyPromotionWrites; written++ {
				staged, next := newTestAccountKeys(t), newTestAccountKeys(t)
				store := NewMemorySecretStore()
				if withActive {
					if err := activeAccountKeys.write(store, newTestAccountKeys(t), nil); err != nil {
						t.Fatal(err)
					}
				}
				if err := slot.stage(store, staged); err != nil {
					t.Fatal(err)
				}
				_ = promoteAccountKeys(&writeLimitStore{MemorySecretStore: store, allowed: generationWrites + written}, staged)

				want := next
				err := slot.stage(store, next)
				if written < AccountKeyPromotionWrites {
					want = staged
					if !errors.Is(err, slot.refusal) {
						t.Errorf("%s, active %t, after %d writes: %v, want %v", slot.name, withActive, written, err, slot.refusal)
					}
				} else if err != nil {
					t.Errorf("%s, active %t, after %d writes: %v", slot.name, withActive, written, err)
				}
				if got, ok, err := slot.keys.read(store); err != nil || !ok || got != want {
					t.Errorf("%s, active %t, after %d writes: the slot holds other keys (%v)", slot.name, withActive, written, err)
				}
			}
		}
	}
}

// Every combination of one generation's item in the other's place is refused.
func TestActiveKeysOfTwoGenerationsAreRefused(t *testing.T) {
	a, b := newTestAccountKeys(t), newTestAccountKeys(t)
	items, err := activeAccountKeys.items(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		store := NewMemorySecretStore()
		if err := activeAccountKeys.write(store, a, nil); err != nil {
			t.Fatal(err)
		}
		if signs, opens := activeUse(t, store, nil); signs != a.SigningPrivateKey || opens != a.EncryptionPrivateKey {
			t.Fatal("a complete set is not usable")
		}
		if err := store.Set(config.Service, item.name, item.value); err != nil {
			t.Fatal(err)
		}
		if signs, opens := activeUse(t, store, ErrAccountKeyRotationPending); signs != "" && opens != "" {
			t.Fatalf("%s of another generation went unnoticed", item.name)
		}
		if err := store.Delete(config.Service, item.name); err != nil {
			t.Fatal(err)
		}
		if item.name == config.DragPassKeeperPrivateKey {
			if _, err := GetSigningPrivateKeyForUse(store); !errors.Is(err, ErrSecretNotFound) {
				t.Fatalf("a device without a signing key: %v, want ErrSecretNotFound", err)
			}
			continue
		}
		if _, err := GetSigningPrivateKeyForUse(store); item.name != config.DragPassKeeperEncryptionPrivateKey && !errors.Is(err, ErrAccountKeyRotationPending) {
			t.Fatalf("without %s the signing key reads as: %v", item.name, err)
		}
	}
}

// Only a set that belongs together is staged, and half a staged slot is none.
func TestStagingTakesOnlyAWholeSet(t *testing.T) {
	good, other := newTestAccountKeys(t), newTestAccountKeys(t)
	oneKey := good
	oneKey.EncryptionPrivateKey, oneKey.EncryptionPublicKey = good.SigningPrivateKey, good.SigningPublicKey
	signer, err := crypto.AccountSigningKey.ParsePrivate(good.SigningPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := crypto.AccountKeyFingerprint([]byte(good.SigningPublicKey))
	signature, err := crypto.SignData(signer, proto.AccountEncryptionKeyCanonical(
		good.AccountID, fingerprint, fingerprint, string(crypto.AccountEncryptionKey.Algorithm())))
	if err != nil {
		t.Fatal(err)
	}
	oneKey.EncryptionKeySignature = base64.StdEncoding.EncodeToString(signature)
	for name, edit := range map[string]func(*AccountKeys){
		"another encryption private key": func(k *AccountKeys) { k.EncryptionPrivateKey = other.EncryptionPrivateKey },
		"another encryption public key":  func(k *AccountKeys) { k.EncryptionPublicKey = other.EncryptionPublicKey },
		"another signing private key":    func(k *AccountKeys) { k.SigningPrivateKey = other.SigningPrivateKey },
		"another signing public key":     func(k *AccountKeys) { k.SigningPublicKey = other.SigningPublicKey },
		"another account":                func(k *AccountKeys) { k.AccountID = "22222222-2222-4222-8222-222222222222" },
		"another statement":              func(k *AccountKeys) { k.EncryptionKeySignature = other.EncryptionKeySignature },
		"no statement":                   func(k *AccountKeys) { k.EncryptionKeySignature = "" },
		"one key for both uses":          func(k *AccountKeys) { *k = oneKey },
	} {
		bad := good
		edit(&bad)
		store := NewMemorySecretStore()
		if err := StagePendingAccountKeys(store, bad); err == nil {
			t.Errorf("%s was staged", name)
		}
		if err := StagePendingRecoveryKeypair(store, bad); err == nil {
			t.Errorf("%s was staged for a recovery", name)
		}
	}

	for allowed := 0; allowed < AccountKeyPromotionWrites; allowed++ {
		store := NewMemorySecretStore()
		if err := StagePendingRecoveryKeypair(&writeLimitStore{MemorySecretStore: store, allowed: allowed}, good); err == nil {
			t.Fatal("a staging whose write failed succeeded")
		}
		if staged, err := HasPendingRecoveryKeypair(store); err != nil || staged {
			t.Fatalf("%d staged items read as a staged recovery: %v", allowed, err)
		}
		if keys, err := StagedAccountKeypairs(store); err != nil || len(keys) != 0 {
			t.Fatalf("%d staged items are offered for a sign-in: %v", allowed, err)
		}
	}
}

// The session code opens with the encryption key. The opener is never handed
// a signing key, whichever slot it is asked about.
func TestTheSessionCodeIsOpenedOnlyWithEncryptionKeys(t *testing.T) {
	store := NewMemorySecretStore()
	active, pending, recovery := newTestAccountKeys(t), newTestAccountKeys(t), newTestAccountKeys(t)
	if err := activeAccountKeys.write(store, active, nil); err != nil {
		t.Fatal(err)
	}
	if err := StagePendingAccountKeys(store, pending); err != nil {
		t.Fatal(err)
	}
	if err := StagePendingRecoveryKeypair(store, recovery); err != nil {
		t.Fatal(err)
	}
	var offered []string
	_, _, err := AcceptSessionCode(store, func(privateKeyPEM string) (string, bool) {
		offered = append(offered, privateKeyPEM)
		return "", false
	})
	if !errors.Is(err, ErrSessionCodeUnopened) {
		t.Fatalf("accept: %v", err)
	}
	want := []string{recovery.EncryptionPrivateKey, pending.EncryptionPrivateKey, active.EncryptionPrivateKey}
	if len(offered) != len(want) {
		t.Fatalf("%d keys offered, want %d", len(offered), len(want))
	}
	for i := range want {
		if offered[i] != want[i] {
			t.Fatalf("key %d offered is not the slot's encryption key", i)
		}
	}
}

// A rotation whose page was lost after the server took it is promoted by the
// next sign-in's session code instead of by its own promote. Its staged Key
// Transparency event has to become known there too, or this Keeper's own
// account monitor meets a rotation it does not know.
func TestASessionCodeThatPromotesARotationPromotesItsTransparencyEvent(t *testing.T) {
	store := NewMemorySecretStore()
	old, rotated := newTestAccountKeys(t), newTestAccountKeys(t)
	if err := activeAccountKeys.write(store, old, nil); err != nil {
		t.Fatal(err)
	}
	if err := StagePendingAccountKeys(store, rotated); err != nil {
		t.Fatal(err)
	}
	statement := []byte("rotation statement")
	eventID, err := PendingKeyTransparencyEventID([]byte(rotated.SigningPublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if err := StageKeyTransparencyEvent(store, accountKeysTestAccount, eventID, statement); err != nil {
		t.Fatal(err)
	}
	accepted, _, err := AcceptSessionCode(store, func(privateKeyPEM string) (string, bool) {
		return "code", privateKeyPEM == rotated.EncryptionPrivateKey
	})
	if err != nil || accepted != SessionCodeAcceptedSignup {
		t.Fatalf("accept: %q %v", accepted, err)
	}
	if known, err := HasKnownKeyTransparencyEvent(store, accountKeysTestAccount, statement); err != nil || !known {
		t.Fatalf("the promoted rotation's event is not known: %t %v", known, err)
	}
}

// The encryption key record stores the key's label, and a record with another
// one is no record: the slot it is in is not usable.
func TestEncryptionRecordLabelIsTheKeys(t *testing.T) {
	keys, store := newTestAccountKeys(t), NewMemorySecretStore()
	if err := activeAccountKeys.write(store, keys, nil); err != nil {
		t.Fatal(err)
	}
	if err := StagePendingAccountKeys(store, newTestAccountKeys(t)); err != nil {
		t.Fatal(err)
	}
	const label = `"alg":"rsa-oaep-sha256-2048"`
	relabel := func(item, with string) {
		t.Helper()
		raw, err := store.Get(config.Service, item)
		if err != nil || strings.Count(raw, label) != 1 {
			t.Fatalf("%s does not store the label: %q (%v)", item, raw, err)
		}
		if err := store.Set(config.Service, item, strings.Replace(raw, label, with, 1)); err != nil {
			t.Fatal(err)
		}
	}

	relabel(config.PendingDragPassKeeperEncryptionPublicKey, `"alg":"rsa-pss-sha256"`)
	if _, ok, err := pendingAccountKeys.read(store); ok || err != nil {
		t.Errorf("a staged slot with another label: ok=%t err=%v", ok, err)
	}
	if _, err := GetPendingPublicKeys(store); !errors.Is(err, ErrSecretNotFound) {
		t.Errorf("staged public keys with another label: %v, want ErrSecretNotFound", err)
	}
	if signs, opens := activeUse(t, store, nil); signs != keys.SigningPrivateKey || opens != keys.EncryptionPrivateKey {
		t.Error("the active keys are not usable before their record is relabeled")
	}
	relabel(config.DragPassKeeperEncryptionPublicKey, `"alg":"another"`)
	if signs, opens := activeUse(t, store, ErrAccountKeyRotationPending); signs != "" || opens != "" {
		t.Error("the active keys are usable with another label")
	}
}
