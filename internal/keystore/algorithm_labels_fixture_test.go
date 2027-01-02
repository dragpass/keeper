package keystore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// algorithmLabelsSHA256 is the hash of testdata/algorithm-labels-v1.json,
// which ariadne and dragpass hold byte for byte. A copy edited alone fails
// here instead of moving one repository.
const algorithmLabelsSHA256 = "a8fb0a4bddedc010ecdd394286f5df878e05d75ac9931626c661b79968865ffc"

type algorithmLabels struct {
	Labels struct {
		Signature []string `json:"signature"`
		Wrap      []string `json:"wrap"`
		Envelope  []string `json:"envelope"`
		RawKey    []string `json:"raw_key"`
	} `json:"labels"`
	RecipientRoles map[string]struct {
		Wrap     []string `json:"wrap"`
		Envelope []string `json:"envelope"`
	} `json:"recipient_roles"`
	RawRoles          map[string][]string `json:"raw_roles"`
	UnknownWrapLabels []string            `json:"unknown_wrap_labels"`
	ShareEnvelope     struct {
		ShareIndex  int    `json:"share_index"`
		WrappedKey  string `json:"wrapped_key"`
		Ciphertext  string `json:"ciphertext"`
		WrappingAlg string `json:"wrapping_alg"`
		StoredJSON  string `json:"stored_json"`
		ShareDigest string `json:"share_digest"`
	} `json:"share_envelope"`
}

func loadAlgorithmLabels(t *testing.T) algorithmLabels {
	t.Helper()
	raw, err := os.ReadFile("testdata/algorithm-labels-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != algorithmLabelsSHA256 {
		t.Fatalf("the shared fixture was edited: sha256 %x", sum)
	}
	var fixture algorithmLabels
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func TestAlgorithmLabelsFixtureKnownWrapLabels(t *testing.T) {
	fixture := loadAlgorithmLabels(t)
	for _, label := range append(append([]string{}, fixture.Labels.Wrap...), fixture.Labels.Envelope...) {
		if !crypto.KnownWrapLabel(label) {
			t.Errorf("wrap label %q is unknown", label)
		}
	}
	for _, label := range append(append([]string{}, fixture.UnknownWrapLabels...), append(fixture.Labels.Signature, fixture.Labels.RawKey...)...) {
		if crypto.KnownWrapLabel(label) {
			t.Errorf("%q is taken for a wrap label", label)
		}
	}
}

func TestAlgorithmLabelsFixtureRoles(t *testing.T) {
	fixture := loadAlgorithmLabels(t)
	pair, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	// A role that is asked without a key answers as its keys do.
	for name, role := range map[string]crypto.PEMRole{"archive_key": crypto.ArchiveKey, "archive_session_key": crypto.ArchiveSessionKey} {
		for _, label := range append(append([]string{}, fixture.Labels.Envelope...), append(fixture.UnknownWrapLabels, fixture.Labels.Wrap...)...) {
			if role.AcceptsEnvelope(label) != slices.Contains(fixture.RecipientRoles[name].Envelope, label) {
				t.Errorf("%s: AcceptsEnvelope(%q) = %t", name, label, role.AcceptsEnvelope(label))
			}
		}
	}
	if crypto.ServerKey.AcceptsEnvelope(fixture.Labels.Envelope[0]) {
		t.Error("a server key takes envelopes")
	}
	type recipient interface{ WrapAlgorithm() crypto.Algorithm }
	parsers := map[string]func() (recipient, error){
		"account_encryption_key": func() (recipient, error) { return crypto.AccountEncryptionKey.ParsePublic(pair.PublicKey) },
		"archive_key":            func() (recipient, error) { return crypto.ArchiveKey.ParsePublic(pair.PublicKey) },
		"archive_session_key":    func() (recipient, error) { return crypto.ArchiveSessionKey.ParsePublic(pair.PublicKey) },
	}
	if len(parsers) != len(fixture.RecipientRoles) {
		t.Fatalf("the fixture has %d recipient roles", len(fixture.RecipientRoles))
	}
	for name, role := range fixture.RecipientRoles {
		parse, known := parsers[name]
		if !known {
			t.Errorf("unknown recipient role %q", name)
			continue
		}
		key, err := parse()
		if err != nil {
			t.Fatal(err)
		}
		if got := []string{string(key.WrapAlgorithm())}; !reflect.DeepEqual(got, role.Wrap) {
			t.Errorf("%s: wraps are labelled %v, want %v", name, got, role.Wrap)
		}
		envelopes := []string{}
		if labelled, ok := key.(interface{ EnvelopeAlgorithm() crypto.Algorithm }); ok {
			envelopes = append(envelopes, string(labelled.EnvelopeAlgorithm()))
		}
		if !reflect.DeepEqual(envelopes, role.Envelope) {
			t.Errorf("%s: envelopes are labelled %v, want %v", name, envelopes, role.Envelope)
		}
	}
	raw := map[string]crypto.RawRole{
		"device_request_key": crypto.RequestKey, "mls_leaf_key": crypto.MLSLeafKey,
		"share_proof_key": crypto.ShareProofKey, "recovery_proof_key": crypto.RecoveryProofKey,
	}
	if len(raw) != len(fixture.RawRoles) {
		t.Fatalf("the fixture has %d raw roles", len(fixture.RawRoles))
	}
	for name, labels := range fixture.RawRoles {
		role, known := raw[name]
		if !known || len(labels) != 1 || string(role.Algorithm()) != labels[0] || !role.Accepts(labels[0]) {
			t.Errorf("raw role %q does not take exactly %v", name, labels)
		}
		for _, label := range append(append([]string{"", "x"}, fixture.Labels.Wrap...), fixture.Labels.Signature...) {
			if role.Accepts(label) {
				t.Errorf("raw role %q accepts %q", name, label)
			}
		}
	}
}

// The stored form has one member order, and the digest both sides bind covers
// the envelope without its label.
func TestAlgorithmLabelsFixtureShareEnvelope(t *testing.T) {
	envelope := loadAlgorithmLabels(t).ShareEnvelope
	for name, form := range map[string]any{
		"a combine share":     proto.RewrappedShareInput{WrappedKey: envelope.WrappedKey, Ciphertext: envelope.Ciphertext, WrappingAlg: envelope.WrappingAlg},
		"a requester proof":   proto.ArchiveRequesterProofEnvelope{WrappedKey: envelope.WrappedKey, Ciphertext: envelope.Ciphertext, WrappingAlg: envelope.WrappingAlg},
		"a share rewrap data": proto.ArchiveShareRewrapResponseData{WrappedKey: envelope.WrappedKey, Ciphertext: envelope.Ciphertext, WrappingAlg: envelope.WrappingAlg},
	} {
		encoded, err := json.Marshal(form)
		if err != nil {
			t.Fatal(err)
		}
		if string(encoded) != envelope.StoredJSON {
			t.Errorf("%s encodes as %s", name, encoded)
		}
	}
	if got := proto.ArchiveShareEnvelopeDigest(envelope.ShareIndex, envelope.WrappedKey, envelope.Ciphertext); got != envelope.ShareDigest {
		t.Errorf("share digest = %s, want %s", got, envelope.ShareDigest)
	}
}
