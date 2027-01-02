// Tests for the test doubles themselves, and the guard that keeps them out of
// the production import graph.
package testdouble

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// A test rebuilds a log leaf from the statement, so the statement of one
// account has to be the same bytes at every call.
func TestEncryptionKeySignatureIsTheSameAtEveryCall(t *testing.T) {
	pair, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	const other = "22222222-2222-4222-8222-222222222222"
	if EncryptionKeySignature(pair, AccountID) != EncryptionKeySignature(pair, AccountID) {
		t.Fatal("one account's statement changed between two calls")
	}
	for _, account := range []string{AccountID, other} {
		if _, err := proto.VerifyAccountEncryptionKey(account, pair.PublicKey, EncryptionPairOf(pair.PublicKey).PublicKey,
			string(crypto.AccountEncryptionKey.Algorithm()), EncryptionKeySignature(pair, account)); err != nil {
			t.Fatalf("the statement for %s does not verify: %v", account, err)
		}
	}
}

func TestMemoryLogger_PrintlnCaptured(t *testing.T) {
	l := NewMemoryLogger()
	l.Println("hello", "world")

	msgs := l.Messages()
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	// fmt.Sprintln inserts a space between args and a newline at the end.
	if msgs[0] != "hello world\n" {
		t.Fatalf("got %q", msgs[0])
	}
}

func TestMemoryLogger_PrintfCaptured(t *testing.T) {
	l := NewMemoryLogger()
	l.Printf("key=%s val=%d", "alpha", 42)

	msgs := l.Messages()
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	if msgs[0] != "key=alpha val=42" {
		t.Fatalf("got %q", msgs[0])
	}
}

func TestMemoryLogger_Contains(t *testing.T) {
	l := NewMemoryLogger()
	l.Printf("user=%s action=login", "alice")

	if !l.Contains("alice") {
		t.Fatalf("expected to contain alice")
	}
	if l.Contains("bob") {
		t.Fatalf("must not match unrelated substring")
	}
}

func TestMemoryLogger_DoesNotEchoSecret(t *testing.T) {
	// Regression guard pattern — example of asserting that secrets are not
	// echoed into logs when a real handler is invoked with the logger injected.
	l := NewMemoryLogger()
	const secret = "SUPER_SECRET_DO_NOT_LEAK"

	// A correct handler must not log the secret.
	l.Printf("processing request: action=%s", "login")
	l.Println("login succeeded")

	if l.Contains(secret) {
		t.Fatalf("secret leaked into log: %v", l.Messages())
	}
}

func TestMemoryLogger_MessagesReturnsCopy(t *testing.T) {
	// Mutating the slice returned to the caller must not affect logger internals.
	l := NewMemoryLogger()
	l.Println("a")
	l.Println("b")

	msgs := l.Messages()
	msgs[0] = "MUTATED"

	again := l.Messages()
	if again[0] == "MUTATED" {
		t.Fatalf("Messages must return defensive copy")
	}
}

func TestMemoryLogger_Reset(t *testing.T) {
	l := NewMemoryLogger()
	l.Println("first")
	l.Reset()
	l.Println("second")

	msgs := l.Messages()
	if len(msgs) != 1 {
		t.Fatalf("Reset failed, got %d messages", len(msgs))
	}
	if msgs[0] != "second\n" {
		t.Fatalf("got %q", msgs[0])
	}
}

func TestAlwaysOKVerifier_AcceptsAnyInput(t *testing.T) {
	v := AlwaysOKVerifier{}
	cases := []struct {
		token, sig string
		ver        uint
	}{
		{"any", "any", 0},
		{"", "", 1},
		{"long-challenge-token", "AAAAAAAA", 99},
	}
	for _, c := range cases {
		if err := v.Verify(c.token, c.sig, c.ver); err != nil {
			t.Errorf("AlwaysOK rejected (%v): %v", c, err)
		}
	}
}

// It passes every signature but not every label, so a handler test still sees
// a wrong label refused.
func TestAlwaysOKVerifier_LabelIsAServerKeysScheme(t *testing.T) {
	v := AlwaysOKVerifier{}
	if err := v.VerifyLabeled("token", "sig", 1, "rsa-pss-sha256"); err != nil {
		t.Errorf("a server key's label: %v", err)
	}
	if err := v.VerifyLabeled("token", "sig", 1, "rsa-pkcs1-sha256"); err == nil {
		t.Error("another label was accepted")
	}
}

func TestAlwaysFailVerifier_DefaultErrorMessage(t *testing.T) {
	v := AlwaysFailVerifier{}
	err := v.Verify("any", "any", 0)
	if err == nil {
		t.Fatalf("expected error")
	}
	// Preserve the prefix that existing handler code checks.
	if !strings.Contains(err.Error(), "server signature verification failed") {
		t.Fatalf("error must include 'server signature verification failed' prefix, got %q", err.Error())
	}
}

func TestAlwaysFailVerifier_RespectsCustomError(t *testing.T) {
	custom := errors.New("custom verifier failure")
	v := AlwaysFailVerifier{Err: custom}
	err := v.Verify("any", "any", 0)
	if !errors.Is(err, custom) {
		t.Fatalf("expected custom error, got %v", err)
	}
}

// TestNoProductionPackageImportsTestDouble lists the non-test dependencies of
// the module's binaries for every OS the Keeper ships on, under each build tag
// set the Makefile and CI use, and fails if testdouble is among them.
func TestNoProductionPackageImportsTestDouble(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list nine times")
	}
	const module = "github.com/dragpass/keeper"
	for _, goos := range []string{"darwin", "linux", "windows"} {
		for _, tags := range []string{"", "mls", "mls,keeper_killseam"} {
			cmd := exec.Command("go", "list", "-deps", "-tags="+tags, module, module+"/cmd/action-manifest")
			cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=1")
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("go list (GOOS=%s tags=%q): %v", goos, tags, err)
			}
			for _, dep := range strings.Fields(string(out)) {
				if dep == module+"/internal/keystore/testdouble" {
					t.Errorf("a production package imports testdouble (GOOS=%s tags=%q)", goos, tags)
				}
			}
		}
	}
}

// The in-memory store refuses a value over the smallest platform limit the
// way go-keyring does on Windows, so a test using it fails on a record that
// a release build could not store.
func TestMemorySecretStore_RefusesValueOverPlatformLimit(t *testing.T) {
	s := NewMemorySecretStore()
	if err := s.Set("svc", "fits", strings.Repeat("a", keychain.ItemValueLimit)); err != nil {
		t.Fatalf("value at the limit refused: %v", err)
	}
	if err := s.Set("svc", "fits", strings.Repeat("b", keychain.ItemValueLimit+1)); !errors.Is(err, keyring.ErrSetDataTooBig) {
		t.Fatalf("oversized value: err = %v", err)
	}
	if v, _ := s.Get("svc", "fits"); v != strings.Repeat("a", keychain.ItemValueLimit) {
		t.Fatal("refused write changed the stored value")
	}
	s.LiftItemValueLimit()
	if err := s.Set("svc", "big", strings.Repeat("c", 3*keychain.ItemValueLimit)); err != nil {
		t.Fatalf("Set after LiftItemValueLimit: %v", err)
	}
}
