// credential_signature_alg_test.go — the label beside a credential signature
// has to be the scheme of the server key that server_key_version names. It is
// not enough that Keeper knows the label.

package handlers

import (
	"crypto/rsa"
	"encoding/base64"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/crypto/cryptotest"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/verifier"
)

// keySchemesVerifier is a server key set whose key of each version has the
// given scheme and made every signature it is shown.
type keySchemesVerifier map[uint]crypto.Algorithm

func (keySchemesVerifier) Verify(string, string, uint) error { return nil }

func (v keySchemesVerifier) VerifyLabeled(_, _ string, version uint, label string) error {
	if label != string(v[version]) {
		return crypto.ErrSignatureAlgorithm
	}
	return nil
}

// Version 1 is a key of the scheme in use, version 2 a key of another one.
var twoSchemes = keySchemesVerifier{1: crypto.RSAPSSSHA256, 2: crypto.Ed25519}

func TestCredentialPolicyLabelIsTheSchemeOfTheNamedServerKey(t *testing.T) {
	for _, c := range []struct {
		name    string
		version uint
		label   string
		runs    bool
	}{
		{"the named key's scheme", 1, "rsa-pss-sha256", true},
		{"another key's scheme", 1, "ed25519", false},
		{"a known label that is not the named key's", 2, "rsa-pss-sha256", false},
		{"the other key's own scheme", 2, "ed25519", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			rig := newPersonalCredentialRig(t)
			rig.deps.ServerKeyVerifier = twoSchemes
			rig.req.ExecutionConfirmation = rig.confirmation()
			rig.req.Policy.ServerKeyVersion, rig.req.Policy.SignatureAlg = c.version, c.label

			resp := HandleCredentialHTTPRequest(rig.deps, rig.req)
			if c.runs {
				if !resp.Success || rig.hits.Load() != 1 {
					t.Fatalf("success=%v code=%s error=%q hits=%d", resp.Success, resp.ErrorCode, resp.Error, rig.hits.Load())
				}
				return
			}
			if resp.Success || resp.ErrorCode != string(errs.ErrCodeValidation) ||
				resp.Error != "unsupported credential policy signature algorithm" {
				t.Fatalf("success=%v code=%q error=%q", resp.Success, resp.ErrorCode, resp.Error)
			}
			refusedBeforeAnythingRan(t, rig)
		})
	}
}

func TestExecutionConfirmationLabelIsTheSchemeOfTheNamedServerKey(t *testing.T) {
	for _, c := range []struct {
		name    string
		version uint
		label   string
		runs    bool
	}{
		{"the named key's scheme", 1, "rsa-pss-sha256", true},
		{"another key's scheme", 1, "ed25519", false},
		{"a known label that is not the named key's", 2, "rsa-pss-sha256", false},
		{"the other key's own scheme", 2, "ed25519", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			rig := newPersonalCredentialRig(t)
			rig.deps.ServerKeyVerifier = twoSchemes
			confirmation := rig.confirmation()
			confirmation.ServerKeyVersion, confirmation.SignatureAlg = c.version, c.label
			rig.req.ExecutionConfirmation = confirmation

			resp := HandleCredentialHTTPRequest(rig.deps, rig.req)
			if c.runs {
				if !resp.Success || rig.hits.Load() != 1 {
					t.Fatalf("success=%v code=%s error=%q hits=%d", resp.Success, resp.ErrorCode, resp.Error, rig.hits.Load())
				}
				return
			}
			if resp.Success || resp.ErrorCode != string(errs.ErrCodeCredentialConfirmationInvalid) ||
				resp.Error != "unsupported execution confirmation signature algorithm" {
				t.Fatalf("success=%v code=%q error=%q", resp.Success, resp.ErrorCode, resp.Error)
			}
			refusedBeforeAnythingRan(t, rig)
		})
	}
}

// refusedBeforeAnythingRan: the target saw no request and the execution nonce
// is still there to spend.
func refusedBeforeAnythingRan(t *testing.T, rig personalCredentialRig) {
	t.Helper()
	if rig.hits.Load() != 0 {
		t.Fatalf("the target received %d request(s)", rig.hits.Load())
	}
	if !rig.deps.CredentialNonces.Consume(rig.nonce, rig.deps.Now()) {
		t.Fatal("a refused request spent the execution nonce")
	}
}

// The production verifier with a real key: both signatures are genuine, and
// only the label differs.
func TestCredentialLabelsAgainstAStoredServerKey(t *testing.T) {
	rig := newPersonalCredentialRig(t)
	key := msgTestServerKey()
	publicPEM, err := crypto.PublicKeyToPEM(cryptotest.Public(&key.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if err := keychain.SaveServerPublicKeyForVersion(rig.deps.Store, 1, publicPEM); err != nil {
		t.Fatal(err)
	}
	rig.deps.ServerKeyVerifier = verifier.NewDefaultServerKeyVerifier(rig.deps.Store)

	policy := rig.req.Policy
	policy.Signature = signAsServer(t, key, canonicalCredentialPolicy(policy))
	confirmation := *rig.confirmation()
	confirmation.Signature = signAsServer(t, key, canonicalExecutionConfirmation(confirmation))

	if ok, resp := verifyCredentialPolicy(rig.deps, []byte(credTestAAD), policy); !ok {
		t.Fatalf("the honest policy: %+v", resp)
	}
	if ok, resp := verifyExecutionConfirmation(rig.deps, policy, &confirmation); !ok {
		t.Fatalf("the honest confirmation: %+v", resp)
	}
	for _, label := range []string{"", "ed25519", "rsa-oaep-sha256-2048", "RSA-PSS-SHA256", "rsa-pss-sha512"} {
		mislabeled := policy
		mislabeled.SignatureAlg = label
		if ok, resp := verifyCredentialPolicy(rig.deps, []byte(credTestAAD), mislabeled); ok || resp.ErrorCode != string(errs.ErrCodeValidation) {
			t.Errorf("policy labeled %q: ok=%t code=%q", label, ok, resp.ErrorCode)
		}
		other := confirmation
		other.SignatureAlg = label
		if ok, resp := verifyExecutionConfirmation(rig.deps, policy, &other); ok || resp.ErrorCode != string(errs.ErrCodeCredentialConfirmationInvalid) {
			t.Errorf("confirmation labeled %q: ok=%t code=%q", label, ok, resp.ErrorCode)
		}
	}

	// The label does not stand in for the signature.
	forged := policy
	forged.TargetPath = "/other"
	if ok, resp := verifyCredentialPolicy(rig.deps, []byte(credTestAAD), forged); ok || resp.ErrorCode != string(errs.ErrCodeCryptoFailure) {
		t.Errorf("a changed policy: ok=%t code=%q", ok, resp.ErrorCode)
	}
}

func signAsServer(t *testing.T, key *rsa.PrivateKey, canonical string) string {
	t.Helper()
	signature, err := crypto.SignData(cryptotest.Private(key), canonical)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(signature)
}
