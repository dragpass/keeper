//go:build keeper_e2e

package handlers

// refresh_server_keys in a keeper_e2e build. With no root key, this build
// alone installs a set unverified (anchor.UnverifiedServerKeysAllowed) so a
// test stack can run without a root; every rule but the signature still
// holds (K15). A root a test generates is read from
// KEEPER_ROOT_PUBLIC_KEY_BASE64, which only this build reads.

import (
	"crypto/rsa"
	"encoding/base64"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
)

// withoutRoot clears the environment root, so the build runs unverified.
func withoutRoot(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	t.Setenv("KEEPER_ROOT_PUBLIC_KEY_BASE64", "")
	return nil
}

// withEnvironmentRoot generates a root and trusts it through the
// environment for the duration of the test.
func withEnvironmentRoot(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	kp, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := cryptotest.ParsePrivateKey(kp.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEEPER_ROOT_PUBLIC_KEY_BASE64", base64.StdEncoding.EncodeToString([]byte(kp.PublicKey)))
	return priv
}

func TestE2EUnsignedSetInstallsUnverified(t *testing.T) {
	caseAcceptsSet(t, withoutRoot(t))
}

func TestE2EUnsignedRefusesALowerSequence(t *testing.T) {
	caseRefusesLowerSequence(t, withoutRoot(t))
}

func TestE2EUnsignedRefusesAnEqualSequenceWithAnotherPayload(t *testing.T) {
	caseRefusesEqualSequenceOtherPayload(t, withoutRoot(t))
}

func TestE2EUnsignedIdenticalResendChangesNothing(t *testing.T) {
	caseIdenticalResendChangesNothing(t, withoutRoot(t))
}

func TestE2EUnsignedIdenticalResendRepairsSlots(t *testing.T) {
	caseIdenticalResendRepairsSlots(t, withoutRoot(t))
}

func TestE2EUnsignedRefusesAChangedPEMForAKnownVersion(t *testing.T) {
	caseRefusesChangedPEMOfKnownVersion(t, withoutRoot(t))
}

func TestE2EUnsignedExpiredSetIsRefusedAtUse(t *testing.T) {
	caseExpiredSetInstallsButIsRefusedAtUse(t, withoutRoot(t))
}

func TestE2EUnsignedRetiredVersionIsUnusable(t *testing.T) {
	caseRetiredVersionIsUnusable(t, withoutRoot(t))
}

func TestE2EEnvironmentRootAcceptsASignedSet(t *testing.T) {
	caseAcceptsSet(t, withEnvironmentRoot(t))
}

func TestE2EEnvironmentRootRefusesALowerSequence(t *testing.T) {
	caseRefusesLowerSequence(t, withEnvironmentRoot(t))
}

func TestE2EEnvironmentRootIdenticalResendRepairsSlots(t *testing.T) {
	caseIdenticalResendRepairsSlots(t, withEnvironmentRoot(t))
}

func TestE2EUnsignedRecordReadErrorRefusesRefresh(t *testing.T) {
	caseRecordReadErrorRefusesRefresh(t, withoutRoot(t))
}

func TestE2EUnsignedRefusesARetiredVersionComingBack(t *testing.T) {
	caseRefusesARetiredVersionComingBack(t, withoutRoot(t))
}

func TestE2EUnsignedAcceptsASkipAhead(t *testing.T) {
	caseAcceptsASkipAhead(t, withoutRoot(t))
}
