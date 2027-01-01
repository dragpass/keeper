// operator_proof_test.go — the operator ceremony key pair against the
// cross-repository golden vector. ariadne checks in the same
// testdata/operator-recovery-proof-v1.json.

package recoverykey

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

type operatorProofVectors struct {
	Derivation struct {
		SaltPrefix string `json:"salt_prefix"`
		Info       string `json:"info"`
		Vectors    []struct {
			RecoveryKey         string `json:"recovery_key"`
			DerivationAccountID string `json:"derivation_account_id"`
			SeedHex             string `json:"seed_hex"`
			PublicKeyHex        string `json:"public_key_hex"`
			VerifierFingerprint string `json:"verifier_fingerprint"`
		} `json:"vectors"`
		DomainSeparation struct {
			Salt                string `json:"salt"`
			RecoveryAuthSeedHex string `json:"recovery_auth_seed_hex"`
			RecoveryWrapSeedHex string `json:"recovery_wrap_seed_hex"`
			OrgEmergencySeedHex string `json:"org_emergency_seed_hex"`
		} `json:"domain_separation"`
	} `json:"derivation"`
	Requests []struct {
		Request  string `json:"request"`
		ProofB64 string `json:"proof_b64"`
	} `json:"requests"`
}

func loadOperatorProofVectors(t *testing.T) operatorProofVectors {
	t.Helper()
	raw, err := os.ReadFile("../testdata/operator-recovery-proof-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v operatorProofVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Derivation.Vectors) < 3 || len(v.Requests) != 5 {
		t.Fatal("the golden vector file is incomplete")
	}
	return v
}

// The account id is the derivation account's, which for a recovery generation
// is not the signed-in one: the derivation needs no account on this machine.
func TestOperatorProofKeyMatchesTheGoldenVector(t *testing.T) {
	v := loadOperatorProofVectors(t).Derivation
	if v.Info != OperatorProofInfo || v.SaltPrefix != "operator:" {
		t.Fatalf("fixture domain %q / %q", v.Info, v.SaltPrefix)
	}
	for _, vec := range v.Vectors {
		err := WithOperatorProofKey([]byte(vec.RecoveryKey), vec.DerivationAccountID, func(key []byte) error {
			if got := hex.EncodeToString(ed25519.PrivateKey(key).Seed()); got != vec.SeedHex {
				t.Errorf("seed = %s, want %s", got, vec.SeedHex)
			}
			public := ed25519.PrivateKey(key).Public().(ed25519.PublicKey)
			if got := hex.EncodeToString(public); got != vec.PublicKeyHex {
				t.Errorf("public key = %s, want %s", got, vec.PublicKeyHex)
			}
			sum := sha256.Sum256(public)
			if got := hex.EncodeToString(sum[:]); got != vec.VerifierFingerprint {
				t.Errorf("fingerprint = %s, want %s", got, vec.VerifierFingerprint)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestOperatorProofSignatureMatchesTheGoldenVector(t *testing.T) {
	v := loadOperatorProofVectors(t)
	first := v.Derivation.Vectors[0]
	for _, request := range v.Requests {
		err := WithOperatorProofKey([]byte(first.RecoveryKey), first.DerivationAccountID, func(key []byte) error {
			if got := base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(request.Request))); got != request.ProofB64 {
				t.Errorf("proof over %.80q = %s, want %s", request.Request, got, request.ProofB64)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// The proof and an account recovery cannot stand in for each other: the seed
// is none of the seeds the same 24 characters give elsewhere.
func TestOperatorProofSeedIsSeparatedFromTheOtherSeedsOfTheSameKey(t *testing.T) {
	v := loadOperatorProofVectors(t).Derivation
	first, d := v.Vectors[0], v.DomainSeparation
	normalized, err := Normalize([]byte(first.RecoveryKey))
	if err != nil {
		t.Fatal(err)
	}
	authSeedB64, _, err := Derive([]byte(first.RecoveryKey), d.Salt, Version)
	if err != nil {
		t.Fatal(err)
	}
	authSeed, _ := base64.StdEncoding.DecodeString(authSeedB64)
	wrapSeed, err := hkdfBytes(normalized, []byte(d.Salt), "dragpass-recovery-wrap-v1")
	if err != nil {
		t.Fatal(err)
	}
	emergencySeed, err := DeriveOrgEmergencySeed([]byte(first.RecoveryKey), first.DerivationAccountID)
	if err != nil {
		t.Fatal(err)
	}
	for name, pair := range map[string][2]string{
		"auth seed":      {hex.EncodeToString(authSeed), d.RecoveryAuthSeedHex},
		"wrap seed":      {hex.EncodeToString(wrapSeed), d.RecoveryWrapSeedHex},
		"emergency seed": {hex.EncodeToString(emergencySeed), d.OrgEmergencySeedHex},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s = %s, fixture %s", name, pair[0], pair[1])
		}
		if pair[0] == first.SeedHex {
			t.Errorf("the operator seed equals the %s", name)
		}
	}
}

func TestOperatorProofKeyRefusesAMalformedKeyAndAnEmptyAccount(t *testing.T) {
	never := func([]byte) error { t.Fatal("a key was derived"); return nil }
	account := "11111111-1111-4111-8111-111111111111"
	for _, input := range []string{"", "TEST-KEYT", "TEST-KEYT-ESTK-EYTE-STKE-Y2345", "0EST-KEYT-ESTK-EYTE-STKE-Y234"} {
		if err := WithOperatorProofKey([]byte(input), account, never); err == nil {
			t.Errorf("accepted %d characters", len(input))
		}
	}
	if err := WithOperatorProofKey([]byte("TEST-KEYT-ESTK-EYTE-STKE-Y234"), "", never); err == nil {
		t.Error("accepted an empty derivation account id")
	}
}

// The private key exists only inside the callback, also when it fails.
func TestOperatorProofKeyIsWipedAfterUse(t *testing.T) {
	failure := errors.New("stop")
	for _, want := range []error{nil, failure} {
		var kept []byte
		err := WithOperatorProofKey([]byte("TEST-KEYT-ESTK-EYTE-STKE-Y234"), "11111111-1111-4111-8111-111111111111", func(key []byte) error {
			kept = key
			return want
		})
		if !errors.Is(err, want) {
			t.Fatalf("err = %v", err)
		}
		if len(kept) != ed25519.PrivateKeySize || !bytes.Equal(kept, make([]byte, ed25519.PrivateKeySize)) {
			t.Fatal("the private key was not wiped")
		}
	}
}

func TestOperatorProofSeedIsWipedOnceTheKeyIsMade(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	key, err := keyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	defer zeroize(key)
	if !bytes.Equal(seed, make([]byte, ed25519.SeedSize)) {
		t.Fatal("the seed was not wiped")
	}
	if !bytes.Equal(ed25519.PrivateKey(key).Seed(), bytes.Repeat([]byte{7}, ed25519.SeedSize)) {
		t.Fatal("the key is not the seed's")
	}
}

// A 25th character must not make Normalize move the first 24 to a larger
// array and leave them in the old one: both lengths allocate the same.
func TestNormalizeKeepsOneCopyOfAnOverlongKey(t *testing.T) {
	allocations := func(input string) float64 {
		typed := []byte(input)
		return testing.AllocsPerRun(100, func() {
			if _, err := Normalize(typed); err == nil {
				t.Fatal("a key of another length was accepted")
			}
		})
	}
	short, long := allocations(strings.Repeat("A", Length-1)), allocations(strings.Repeat("A", 3*Length))
	if long != short {
		t.Fatalf("%v allocations for an overlong key, %v for a short one", long, short)
	}
}
