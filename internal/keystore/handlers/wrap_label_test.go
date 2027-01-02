package handlers

import (
	"bytes"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// untouchableStore fails the test on any use: no private key, pin, journal or
// binding may be read before a wrap's label is known.
type untouchableStore struct{ t *testing.T }

func (s untouchableStore) Get(_, account string) (string, error) {
	s.t.Errorf("read %s", account)
	return "", keychain.ErrSecretNotFound
}

func (s untouchableStore) Set(_, account, _ string) error {
	s.t.Errorf("wrote %s", account)
	return nil
}

func (s untouchableStore) Delete(_, account string) error {
	s.t.Errorf("deleted %s", account)
	return nil
}

func withEveryChallengeStore(d Deps) Deps {
	d.GroupRewrapChallenges = NewGroupRewrapChallengeStore()
	d.ArchiveShareChallenges = NewArchiveShareChallengeStore()
	d.ArchiveRotationChallenges = NewArchiveShareChallengeStore()
	d.ArchiveSplitChallenges = NewArchiveShareChallengeStore()
	d.ArchiveProofChallenges = NewArchiveShareChallengeStore()
	return d
}

// A wrap with no label, a misspelt one or a signature's is refused by every
// action that opens one, before anything else the action looks at: none of
// these requests carries the decision or the identity it would need.
func TestUnknownWrapLabelIsRefusedBeforeTheStoreIsTouched(t *testing.T) {
	shares := func(label string) []proto.RewrappedShareInput {
		return []proto.RewrappedShareInput{{WrappingAlg: envelopeLabel}, {WrappingAlg: label}}
	}
	rotation := func(share, grant string) proto.ArchiveRotationRequest {
		return proto.ArchiveRotationRequest{
			Shares: []proto.RotationShare{{WrappingAlg: envelopeLabel}, {WrappingAlg: share}},
			Grants: []proto.RotationGrant{{WrappingAlg: grant}},
		}
	}
	proof := func(wrap, key string) proto.ArchiveShareOpenProofRequest {
		return proto.ArchiveShareOpenProofRequest{WrappingAlg: wrap, ProofKeyAlg: key}
	}
	for _, c := range []struct {
		name, field, known string
		run                func(d Deps, label string) proto.BaseResponse
	}{
		{"group_session_open", "wrapping_alg", wrapLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleGroupSessionOpen(d, proto.GroupSessionOpenRequest{WrappingAlg: l})
		}},
		{"dek_rewrap_with_old_key_to_self", "wrapping_alg", wrapLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleDEKRewrapWithOldKeyToSelf(d, proto.DEKRewrapWithOldKeyToSelfRequest{WrappingAlg: l})
		}},
		{"dek_rewrap_for_member", "wrapping_alg", wrapLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleAuthorizedDEKRewrapForMember(d, proto.DEKRewrapForMemberRequest{WrappingAlg: l})
		}},
		{"dek_rewrap_for_member, authorized", "wrapping_alg", wrapLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleDEKRewrapForMember(d, proto.DEKRewrapForMemberRequest{WrappingAlg: l})
		}},
		{"dek_rewrap_to_pending_key", "wrapping_alg", wrapLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleDEKRewrapToPendingKey(d, proto.DEKRewrapForMemberRequest{WrappingAlg: l})
		}},
		{"dek_unwrap_and_rewrap_for_many", "wrapping_alg", wrapLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleAuthorizedDEKUnwrapAndRewrapForMany(d, proto.DEKUnwrapAndRewrapForManyRequest{WrappingAlg: l})
		}},
		{"dek_unwrap_and_rewrap_for_many, authorized", "wrapping_alg", wrapLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleDEKUnwrapAndRewrapForMany(d, proto.DEKUnwrapAndRewrapForManyRequest{WrappingAlg: l})
		}},
		{"archive_unwrap_and_rewrap", "wrapping_alg", wrapLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleArchiveUnwrapAndRewrap(d, proto.ArchiveUnwrapAndRewrapRequest{WrappingAlg: l})
		}},
		{"archive_quorum_combine_and_rewrap", "wrapping_alg", wrapLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleArchiveQuorumCombineAndRewrap(d, proto.ArchiveQuorumCombineAndRewrapRequest{WrappingAlg: l, RewrappedShares: shares(envelopeLabel)})
		}},
		{"archive_quorum_combine_and_rewrap share", "rewrapped_shares[1].wrapping_alg", envelopeLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleArchiveQuorumCombineAndRewrap(d, proto.ArchiveQuorumCombineAndRewrapRequest{WrappingAlg: wrapLabel, RewrappedShares: shares(l)})
		}},
		{"group_rewrap_prepare member", "wrapping_alg", wrapLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleGroupRewrapPrepare(d, proto.GroupRewrapPrepareRequest{Member: proto.DEKRewrapForMemberRequest{WrappingAlg: l}})
		}},
		{"group_rewrap_prepare many", "wrapping_alg", wrapLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleGroupRewrapPrepare(d, proto.GroupRewrapPrepareRequest{Many: &proto.DEKUnwrapAndRewrapForManyRequest{WrappingAlg: l}})
		}},
		{"group_rewrap_prepare archive", "wrapping_alg", wrapLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleGroupRewrapPrepare(d, proto.GroupRewrapPrepareRequest{Archive: &proto.ArchiveUnwrapAndRewrapRequest{WrappingAlg: l}})
		}},
		{"group_rewrap_prepare combine", "wrapping_alg", wrapLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleGroupRewrapPrepare(d, proto.GroupRewrapPrepareRequest{Combine: &proto.ArchiveQuorumCombineAndRewrapRequest{WrappingAlg: l}})
		}},
		{"group_rewrap_prepare combine share", "rewrapped_shares[1].wrapping_alg", envelopeLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleGroupRewrapPrepare(d, proto.GroupRewrapPrepareRequest{Combine: &proto.ArchiveQuorumCombineAndRewrapRequest{WrappingAlg: wrapLabel, RewrappedShares: shares(l)}})
		}},
		{"archive_quorum_rotation_prepare share", "shares[1].wrapping_alg", envelopeLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleArchiveRotationPrepare(d, proto.ArchiveRotationPrepare{Request: rotation(l, wrapLabel)})
		}},
		{"archive_quorum_rotation_prepare grant", "grants[0].wrapping_alg", wrapLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleArchiveRotationPrepare(d, proto.ArchiveRotationPrepare{Request: rotation(envelopeLabel, l)})
		}},
		{"archive_quorum_combine_to_staged share", "shares[1].wrapping_alg", envelopeLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleArchiveQuorumCombineToStaged(d, proto.ArchiveRotationExecute{Request: rotation(l, wrapLabel)})
		}},
		{"archive_quorum_combine_to_staged grant", "grants[0].wrapping_alg", wrapLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleArchiveQuorumCombineToStaged(d, proto.ArchiveRotationExecute{Request: rotation(envelopeLabel, l)})
		}},
		{"archive_share_prepare", "wrapping_alg", envelopeLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleArchiveSharePrepare(d, proto.ArchiveSharePrepareRequest{Request: proto.ArchiveShareRewrapRequest{WrappingAlg: l}})
		}},
		{"archive_share_rewrap", "wrapping_alg", envelopeLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleArchiveShareRewrap(d, proto.ArchiveShareRewrapRequest{WrappingAlg: l})
		}},
		{"archive_share_proof_prepare", "wrapping_alg", envelopeLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleArchiveShareProofPrepare(d, proto.ArchiveShareProofPrepareRequest{Request: proof(l, proofKeyLabel)})
		}},
		{"archive_share_open_proof", "wrapping_alg", envelopeLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleArchiveShareOpenProof(d, proof(l, proofKeyLabel))
		}},
		{"archive_share_proof_prepare proof key", "proof_key_alg", proofKeyLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleArchiveShareProofPrepare(d, proto.ArchiveShareProofPrepareRequest{Request: proof(envelopeLabel, l)})
		}},
		{"archive_share_open_proof proof key", "proof_key_alg", proofKeyLabel, func(d Deps, l string) proto.BaseResponse {
			return HandleArchiveShareOpenProof(d, proof(envelopeLabel, l))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			unknown := []string{"", "x", "rsa-pss-sha256", "ed25519"}
			if c.known == proofKeyLabel {
				unknown = []string{"", "x", "rsa-pss-sha256", wrapLabel}
			}
			deps, _, _ := newTestDeps(t)
			deps = withEveryChallengeStore(deps)
			deps.Store = untouchableStore{t}
			for _, label := range unknown {
				r := c.run(deps, label)
				if r.Success || r.Data != nil || r.ErrorCode != string(errs.ErrCodeValidation) || !strings.HasPrefix(r.Error, c.field+": ") {
					t.Errorf("label %q: %s %q", label, r.ErrorCode, r.Error)
				}
			}
			deps, _, _ = newTestDeps(t)
			if r := c.run(withEveryChallengeStore(deps), c.known); strings.HasPrefix(r.Error, c.field+": ") {
				t.Errorf("the label %q is refused: %s", c.known, r.Error)
			}
		})
	}
}

// authorizeRewrap prepares req and returns a signed decision for it.
func (f *auditFixture) authorizeRewrap(t *testing.T, req proto.GroupRewrapPrepareRequest) *proto.GroupRewrapDecision {
	t.Helper()
	if f.deps.GroupRewrapChallenges == nil {
		f.deps.GroupRewrapChallenges = NewGroupRewrapChallengeStore()
	}
	if err := f.store.Set(config.Service, config.DeviceID, splitTestDevice); err != nil {
		t.Fatal(err)
	}
	req.TokenID, req.SessionIssuedAtNanos = splitTestToken, 123
	prepared := HandleGroupRewrapPrepare(f.deps, req)
	if !prepared.Success {
		t.Fatalf("prepare %s: %s %s", req.Operation, prepared.ErrorCode, prepared.Error)
	}
	p := prepared.Data.(proto.GroupRewrapPrepareResponseData)
	d := proto.GroupRewrapDecision{Challenge: p.Challenge, AccountID: f.v.AccountID, DeviceID: splitTestDevice, TokenID: splitTestToken,
		SessionIssuedAtNanos: 123, Operation: p.Operation, OrgID: p.OrgID, GroupID: p.GroupID, DEKVersion: p.DEKVersion,
		SourceKind: p.SourceKind, SourceGrantDigest: p.SourceGrantDigest, SourcePolicy: p.SourcePolicy, OutputPolicy: p.OutputPolicy,
		RequestDigest: p.RequestDigest, RecipientsDigest: p.RecipientsDigest,
		IssuedAt: f.clock.now().Unix(), ExpiresAt: f.clock.now().Unix() + 10, ServerKeyVersion: 1}
	d.Signature = f.sign(t, proto.GroupRewrapDecisionCanonical(d))
	return &d
}

const labelTestPeer = "77777777-7777-4777-8777-777777777777"

func labelTestKeyPair(t *testing.T) *crypto.KeyPair {
	t.Helper()
	pair, err := crypto.GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func (f *auditFixture) memberRewrap(t *testing.T) proto.DEKRewrapForMemberRequest {
	t.Helper()
	peer := labelTestKeyPair(t)
	return proto.DEKRewrapForMemberRequest{
		WrappedForMeB64: f.wrapToMe(t, f.pubPEM, legacyContext(f.v)), WrappingAlg: wrapLabel,
		OtherPublicKey: peer.PublicKey, OtherEncryptionPublicKey: encryptionPublicOf(peer), OtherEncryptionKeySignature: vouchFor(peer, labelTestPeer),
		OwnerAccountID: f.v.AccountID, OtherAccountID: labelTestPeer, GrantContext: legacyContext(f.v),
		Operation: "member_invite", SourceKind: "stored_member",
	}
}

// manyRewrap names one recipient of each kind: a peer, this Keeper's own
// account and the org archive key.
func (f *auditFixture) manyRewrap(t *testing.T) proto.DEKUnwrapAndRewrapForManyRequest {
	t.Helper()
	return proto.DEKUnwrapAndRewrapForManyRequest{
		WrappedForMeB64: f.wrapToMe(t, f.pubPEM, legacyContext(f.v)), WrappingAlg: wrapLabel,
		OwnerAccountID: f.v.AccountID, GrantContext: legacyContext(f.v), Operation: "rotation_old_grants", SourceKind: "stored_member",
		Recipients: []proto.DEKRewrapRecipient{
			vouchedRecipient(labelTestKeyPair(t), labelTestPeer), {PublicKey: f.pubPEM}, {PublicKey: labelTestKeyPair(t).PublicKey, OrgArchive: true},
		},
	}
}

func (f *auditFixture) memberRegrant(t *testing.T) proto.ArchiveUnwrapAndRewrapRequest {
	t.Helper()
	archive, member := labelTestKeyPair(t), labelTestKeyPair(t)
	if err := keychain.SaveArchivePrivateKey(f.store, archive.PrivateKey); err != nil {
		t.Fatal(err)
	}
	return proto.ArchiveUnwrapAndRewrapRequest{
		OrgID: f.v.OrgID, OwnerAccountID: f.v.AccountID, RecipientAccountID: labelTestPeer, RecipientPublicKey: member.PublicKey,
		RecipientEncryptionPublicKey: encryptionPublicOf(member), RecipientEncryptionKeySignature: vouchFor(member, labelTestPeer),
		GrantContext: legacyContext(f.v), WrappedForArchiveB64: f.wrapToMe(t, archive.PublicKey, legacyContext(f.v)), WrappingAlg: wrapLabel,
	}
}

// regrantFromAccountSlot is memberRegrant for a grant an ownership handoff
// left under this account's own archive key. The org slot holds another key.
func (f *auditFixture) regrantFromAccountSlot(t *testing.T) proto.ArchiveUnwrapAndRewrapRequest {
	t.Helper()
	req := f.memberRegrant(t)
	account := labelTestKeyPair(t)
	if err := keychain.SaveAccountArchivePrivateKey(f.store, account.PrivateKey); err != nil {
		t.Fatal(err)
	}
	req.WrappedForArchiveB64 = f.wrapToMe(t, account.PublicKey, legacyContext(f.v))
	return req
}

func prepareMember(r proto.DEKRewrapForMemberRequest) proto.GroupRewrapPrepareRequest {
	return proto.GroupRewrapPrepareRequest{Operation: r.Operation, SourceKind: r.SourceKind, Member: r}
}

func prepareMany(r proto.DEKUnwrapAndRewrapForManyRequest) proto.GroupRewrapPrepareRequest {
	return proto.GroupRewrapPrepareRequest{Operation: r.Operation, SourceKind: r.SourceKind, Many: &r}
}

func prepareRegrant(r proto.ArchiveUnwrapAndRewrapRequest) proto.GroupRewrapPrepareRequest {
	return proto.GroupRewrapPrepareRequest{Operation: "archive_member_regrant", SourceKind: "stored_archive", Archive: &r}
}

func prepareCombine(r proto.ArchiveQuorumCombineAndRewrapRequest) proto.GroupRewrapPrepareRequest {
	r.Decision = nil
	return proto.GroupRewrapPrepareRequest{Operation: "quorum_combine", SourceKind: "archive_quorum", Combine: &r}
}

// withShareLabel returns req with the label of its second share replaced.
func withShareLabel(req proto.ArchiveQuorumCombineAndRewrapRequest, label string) proto.ArchiveQuorumCombineAndRewrapRequest {
	req.RewrappedShares = append([]proto.RewrappedShareInput(nil), req.RewrappedShares...)
	req.RewrappedShares[1].WrappingAlg = label
	return req
}

// labelledAction is one authorized request, run with the label of one of its
// wraps replaced.
type labelledAction struct {
	store *testdouble.MemorySecretStore
	known string
	run   func(label string) proto.BaseResponse
	// labels are those of the response's wraps, want what they must be.
	labels func(data any) []string
	want   []string
}

// An unknown label on a request whose decision is good leaves the challenge
// unused and nothing read or written, so the same request with its label
// still runs. What it returns is labelled by the keys it wrapped to.
func TestUnknownWrapLabelConsumesNoChallenge(t *testing.T) {
	memory := func(s keychain.SecretStore) *testdouble.MemorySecretStore { return s.(*testdouble.MemorySecretStore) }
	combineAction := func(t *testing.T, relabel func(proto.ArchiveQuorumCombineAndRewrapRequest, string) proto.ArchiveQuorumCombineAndRewrapRequest, known string) labelledAction {
		f, req := authorizedCombineFixture(t)
		return labelledAction{memory(f.store), known, func(l string) proto.BaseResponse {
			return HandleArchiveQuorumCombineAndRewrap(f.deps, relabel(req, l))
		}, func(data any) []string {
			var out []string
			for _, g := range data.(proto.ArchiveQuorumCombineAndRewrapResponseData).Grants {
				out = append(out, g.WrappingAlg)
			}
			return out
		}, []string{wrapLabel}}
	}
	rotationAction := func(t *testing.T, relabel func(*proto.ArchiveRotationRequest, string), known string) labelledAction {
		c := newSupplementCase(t)
		rot := newRotationRun(t, c.f, c.split, c.f.archiveSourcePEM(t, c.split.OrgID))
		rot.addGrant(t, c.f.archive)
		decision := rot.decision(t)
		return labelledAction{memory(c.f.store), known, func(l string) proto.BaseResponse {
			req := rot.req
			req.Shares = append([]proto.RotationShare(nil), req.Shares...)
			req.Grants = append([]proto.RotationGrant(nil), req.Grants...)
			relabel(&req, l)
			return HandleArchiveQuorumCombineToStaged(c.f.deps, proto.ArchiveRotationExecute{Request: req, Decision: decision})
		}, func(data any) []string {
			var out []string
			for _, g := range data.(proto.RotationOutputs).Grants {
				out = append(out, g.WrappingAlg)
			}
			return out
		}, []string{wrapLabel}}
	}
	for _, c := range []struct {
		name string
		// inDigest: Keeper's own request digest covers the label, so another
		// known one is refused too, as a request that was not prepared.
		inDigest bool
		build    func(t *testing.T) labelledAction
	}{
		{"dek_rewrap_for_member", true, func(t *testing.T) labelledAction {
			f := newAuditFixture(t)
			req := f.memberRewrap(t)
			req.Decision = f.authorizeRewrap(t, prepareMember(req))
			return labelledAction{memory(f.store), wrapLabel, func(l string) proto.BaseResponse {
				r := req
				r.WrappingAlg = l
				return HandleAuthorizedDEKRewrapForMember(f.deps, r)
			}, func(data any) []string { return []string{data.(proto.DEKRewrapForMemberResponseData).WrappingAlg} }, []string{wrapLabel}}
		}},
		{"dek_unwrap_and_rewrap_for_many", true, func(t *testing.T) labelledAction {
			f := newAuditFixture(t)
			req := f.manyRewrap(t)
			req.Decision = f.authorizeRewrap(t, prepareMany(req))
			return labelledAction{memory(f.store), wrapLabel, func(l string) proto.BaseResponse {
				r := req
				r.WrappingAlg = l
				return HandleAuthorizedDEKUnwrapAndRewrapForMany(f.deps, r)
			}, func(data any) []string { return data.(proto.DEKUnwrapAndRewrapForManyResponseData).WrappingAlgs }, []string{wrapLabel, wrapLabel, wrapLabel}}
		}},
		{"archive_unwrap_and_rewrap", true, func(t *testing.T) labelledAction {
			f := newAuditFixture(t)
			req := f.memberRegrant(t)
			req.Decision = f.authorizeRewrap(t, prepareRegrant(req))
			return labelledAction{memory(f.store), wrapLabel, func(l string) proto.BaseResponse {
				r := req
				r.WrappingAlg = l
				return HandleArchiveUnwrapAndRewrap(f.deps, r)
			}, func(data any) []string { return []string{data.(proto.ArchiveUnwrapAndRewrapResponseData).WrappingAlg} }, []string{wrapLabel}}
		}},
		{"archive_unwrap_and_rewrap from the account slot", true, func(t *testing.T) labelledAction {
			f := newAuditFixture(t)
			req := f.regrantFromAccountSlot(t)
			req.Decision = f.authorizeRewrap(t, prepareRegrant(req))
			return labelledAction{memory(f.store), wrapLabel, func(l string) proto.BaseResponse {
				r := req
				r.WrappingAlg = l
				return HandleArchiveUnwrapAndRewrap(f.deps, r)
			}, func(data any) []string { return []string{data.(proto.ArchiveUnwrapAndRewrapResponseData).WrappingAlg} }, []string{wrapLabel}}
		}},
		{"archive_quorum_combine_and_rewrap", true, func(t *testing.T) labelledAction {
			return combineAction(t, func(r proto.ArchiveQuorumCombineAndRewrapRequest, l string) proto.ArchiveQuorumCombineAndRewrapRequest {
				r.WrappingAlg = l
				return r
			}, wrapLabel)
		}},
		{"archive_quorum_combine_and_rewrap share", true, func(t *testing.T) labelledAction {
			return combineAction(t, withShareLabel, envelopeLabel)
		}},
		{"archive_quorum_combine_to_staged share", false, func(t *testing.T) labelledAction {
			return rotationAction(t, func(r *proto.ArchiveRotationRequest, l string) { r.Shares[1].WrappingAlg = l }, envelopeLabel)
		}},
		{"archive_quorum_combine_to_staged grant", false, func(t *testing.T) labelledAction {
			return rotationAction(t, func(r *proto.ArchiveRotationRequest, l string) { r.Grants[0].WrappingAlg = l }, wrapLabel)
		}},
		{"archive_share_rewrap", false, func(t *testing.T) labelledAction {
			f, req, _ := authorizedArchiveShareFixture(t)
			return labelledAction{memory(f.store), envelopeLabel, func(l string) proto.BaseResponse {
				r := req
				r.WrappingAlg = l
				return HandleArchiveShareRewrap(f.deps, r)
			}, func(data any) []string { return []string{data.(proto.ArchiveShareRewrapResponseData).WrappingAlg} }, []string{envelopeLabel}}
		}},
		{"archive_share_open_proof", false, func(t *testing.T) labelledAction {
			f := newProofFixture(t)
			req := f.authorizeProof(t, f.request)
			return labelledAction{memory(f.store), envelopeLabel, func(l string) proto.BaseResponse {
				r := req
				r.WrappingAlg = l
				return HandleArchiveShareOpenProof(f.deps, r)
			}, nil, nil}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := c.build(t)
			before := a.store.Snapshot()
			for _, label := range []string{"", "x", "rsa-pss-sha256", "ed25519"} {
				if r := a.run(label); r.Success || r.Data != nil || r.ErrorCode != string(errs.ErrCodeValidation) {
					t.Fatalf("label %q: %+v", label, r)
				}
			}
			if c.inDigest {
				other := envelopeLabel
				if a.known == envelopeLabel {
					other = wrapLabel
				}
				if r := a.run(other); r.Success || r.Data != nil || r.ErrorCode != string(errs.ErrCodeNotFound) {
					t.Fatalf("a label changed after the preparation: %+v", r)
				}
			}
			if !reflect.DeepEqual(before, a.store.Snapshot()) {
				t.Fatal("a refused label changed the keychain")
			}
			r := a.run(a.known)
			if !r.Success {
				t.Fatalf("the prepared request no longer runs: %s %s", r.ErrorCode, r.Error)
			}
			if a.labels != nil && !reflect.DeepEqual(a.labels(r.Data), a.want) {
				t.Fatalf("labels = %v, want %v", a.labels(r.Data), a.want)
			}
		})
	}
}

// unopenable is the right length for a wrap and opens with no key.
var unopenable = base64.StdEncoding.EncodeToString(make([]byte, 256))

// A known label that is not the opening key's is answered exactly as a wrap
// that does not open, and leaves the same behind: an old wrap under a new
// algorithm is then an ordinary stale grant.
func TestAnotherKnownWrapLabelIsAWrapThatDoesNotOpen(t *testing.T) {
	type outcome struct {
		code string
		// left is what the attempt used up or wrote.
		left string
	}
	grant := func(wrapped, label *string, stale bool) {
		if stale {
			*label = envelopeLabel
		} else {
			*wrapped = unopenable
		}
	}
	envelope := func(wrappedKey, label *string, stale bool) {
		if stale {
			*label = wrapLabel
		} else {
			*wrappedKey = unopenable
		}
	}
	pinned := func(t *testing.T, f *auditFixture, peer string) string {
		t.Helper()
		if _, err := keychain.GetPeerKeyPin(f.store, f.v.AccountID, peer); err != nil {
			return "no pin"
		}
		return "a pin"
	}
	openedSession := func(f *auditFixture, req proto.GroupSessionOpenRequest) outcome {
		// The fixture holds a handle of its own.
		before := f.deps.GroupSessions.Size()
		r := HandleGroupSessionOpen(f.deps, req)
		left := "no handle"
		if f.deps.GroupSessions.Size() != before || r.Data != nil {
			left = "a handle"
		}
		return outcome{r.ErrorCode, left}
	}
	consumed := func(again proto.BaseResponse) string { return "replay: " + again.ErrorCode }

	for _, c := range []struct {
		name string
		want outcome
		run  func(t *testing.T, stale bool) outcome
	}{
		{"group_session_open, legacy", outcome{"crypto_failure", "no handle"}, func(t *testing.T, stale bool) outcome {
			f := newAuditFixture(t)
			req := proto.GroupSessionOpenRequest{EncryptedGroupDEK: f.wrapToMe(t, f.pubPEM, legacyContext(f.v)), WrappingAlg: wrapLabel, GrantContext: legacyContext(f.v)}
			grant(&req.EncryptedGroupDEK, &req.WrappingAlg, stale)
			return openedSession(f, req)
		}},
		{"group_session_open, labelled policy", outcome{proto.GroupGrantPolicyMismatch, "no handle"}, func(t *testing.T, stale bool) outcome {
			f := newAuditFixture(t)
			req := proto.GroupSessionOpenRequest{EncryptedGroupDEK: f.wrapToMe(t, f.pubPEM, f.gc), WrappingAlg: wrapLabel, GrantContext: f.gc}
			grant(&req.EncryptedGroupDEK, &req.WrappingAlg, stale)
			return openedSession(f, req)
		}},
		{"dek_rewrap_with_old_key_to_self", outcome{"crypto_failure", ""}, func(t *testing.T, stale bool) outcome {
			stage := newRecoveryStage(t, false)
			prepared := stage.prepare(t)
			if r := saveSessionCode(stage.deps, serverSessionCode(t, prepared.NewEncryptionPublicKey, stageNewSession)); !r.Success {
				t.Fatal(r.Error)
			}
			wrapped, err := crypto.EncryptData(encryptionKeyOf(t, stage.oldKey.pair.PublicKey), bytes.Repeat([]byte{0x5a}, 32))
			if err != nil {
				t.Fatal(err)
			}
			req := proto.DEKRewrapWithOldKeyToSelfRequest{ChallengeToken: "server-challenge", Signature: "server-signature",
				RecoveryHandle: prepared.RecoveryHandle, EncryptedGroupDEK: base64.StdEncoding.EncodeToString(wrapped), WrappingAlg: wrapLabel, ServerKeyVersion: 1}
			grant(&req.EncryptedGroupDEK, &req.WrappingAlg, stale)
			return outcome{code: HandleDEKRewrapWithOldKeyToSelf(stage.deps, req).ErrorCode}
		}},
		{"dek_rewrap_for_member", outcome{"crypto_failure", "replay: not_found, a pin"}, func(t *testing.T, stale bool) outcome {
			f := newAuditFixture(t)
			req := f.memberRewrap(t)
			grant(&req.WrappedForMeB64, &req.WrappingAlg, stale)
			req.Decision = f.authorizeRewrap(t, prepareMember(req))
			code := HandleAuthorizedDEKRewrapForMember(f.deps, req).ErrorCode
			return outcome{code, consumed(HandleAuthorizedDEKRewrapForMember(f.deps, req)) + ", " + pinned(t, f, labelTestPeer)}
		}},
		{"dek_rewrap_to_pending_key", outcome{"crypto_failure", ""}, func(t *testing.T, stale bool) outcome {
			f := newAuditFixture(t)
			pending := labelTestKeyPair(t)
			if err := keychain.StagePendingAccountKeys(f.store, testdouble.AccountKeysOf(pending, f.v.AccountID)); err != nil {
				t.Fatal(err)
			}
			req := proto.DEKRewrapForMemberRequest{WrappedForMeB64: f.wrapToMe(t, f.pubPEM, legacyContext(f.v)), WrappingAlg: wrapLabel, OtherPublicKey: pending.PublicKey}
			grant(&req.WrappedForMeB64, &req.WrappingAlg, stale)
			return outcome{code: HandleDEKRewrapToPendingKey(f.deps, req).ErrorCode}
		}},
		{"dek_unwrap_and_rewrap_for_many", outcome{"crypto_failure", "replay: not_found, a pin"}, func(t *testing.T, stale bool) outcome {
			f := newAuditFixture(t)
			req := f.manyRewrap(t)
			grant(&req.WrappedForMeB64, &req.WrappingAlg, stale)
			req.Decision = f.authorizeRewrap(t, prepareMany(req))
			code := HandleAuthorizedDEKUnwrapAndRewrapForMany(f.deps, req).ErrorCode
			return outcome{code, consumed(HandleAuthorizedDEKUnwrapAndRewrapForMany(f.deps, req)) + ", " + pinned(t, f, labelTestPeer)}
		}},
		{"archive_unwrap_and_rewrap tries the account slot too", outcome{"crypto_failure", "replay: not_found, a pin, account slot read"}, func(t *testing.T, stale bool) outcome {
			f := newAuditFixture(t)
			req := f.memberRegrant(t)
			grant(&req.WrappedForArchiveB64, &req.WrappingAlg, stale)
			req.Decision = f.authorizeRewrap(t, prepareRegrant(req))
			probe := &archivePrivateReadProbe{SecretStore: f.store}
			f.deps.Store = probe
			left := ""
			code := HandleArchiveUnwrapAndRewrap(f.deps, req).ErrorCode
			if probe.reads == 1 {
				left = ", account slot read"
			}
			return outcome{code, consumed(HandleArchiveUnwrapAndRewrap(f.deps, req)) + ", " + pinned(t, f, labelTestPeer) + left}
		}},
		{"archive_unwrap_and_rewrap with the account slot's own key", outcome{"crypto_failure", "account slot read"}, func(t *testing.T, stale bool) outcome {
			f := newAuditFixture(t)
			req := f.regrantFromAccountSlot(t)
			grant(&req.WrappedForArchiveB64, &req.WrappingAlg, stale)
			req.Decision = f.authorizeRewrap(t, prepareRegrant(req))
			probe := &archivePrivateReadProbe{SecretStore: f.store}
			f.deps.Store = probe
			left := "account slot not read"
			code := HandleArchiveUnwrapAndRewrap(f.deps, req).ErrorCode
			if probe.reads == 1 {
				left = "account slot read"
			}
			return outcome{code, left}
		}},
		{"archive_quorum_combine_and_rewrap old grant", outcome{"crypto_failure", "replay: not_found"}, func(t *testing.T, stale bool) outcome {
			f, req := authorizedCombineFixture(t)
			grant(&req.WrappedOldDEKB64, &req.WrappingAlg, stale)
			req.Decision = f.authorizeRewrap(t, prepareCombine(req))
			code := HandleArchiveQuorumCombineAndRewrap(f.deps, req).ErrorCode
			return outcome{code, consumed(HandleArchiveQuorumCombineAndRewrap(f.deps, req))}
		}},
		{"archive_quorum_combine_and_rewrap share", outcome{"crypto_failure", "replay: not_found"}, func(t *testing.T, stale bool) outcome {
			f, req := authorizedCombineFixture(t)
			envelope(&req.RewrappedShares[1].WrappedKey, &req.RewrappedShares[1].WrappingAlg, stale)
			req.Decision = f.authorizeRewrap(t, prepareCombine(req))
			code := HandleArchiveQuorumCombineAndRewrap(f.deps, req).ErrorCode
			return outcome{code, consumed(HandleArchiveQuorumCombineAndRewrap(f.deps, req))}
		}},
		{"archive_quorum_combine_to_staged share", outcome{"not_found", "consumed, session key read, store unchanged"}, func(t *testing.T, stale bool) outcome {
			return rotationWithStaleLabel(t, func(r *proto.ArchiveRotationRequest) {
				envelope(&r.Shares[1].WrappedKey, &r.Shares[1].WrappingAlg, stale)
			})
		}},
		{"archive_quorum_combine_to_staged grant", outcome{"not_found", "consumed, session key read, store unchanged"}, func(t *testing.T, stale bool) outcome {
			return rotationWithStaleLabel(t, func(r *proto.ArchiveRotationRequest) {
				grant(&r.Grants[0].Wrapped, &r.Grants[0].WrappingAlg, stale)
			})
		}},
		{"archive_share_rewrap", outcome{"crypto_failure", "replay: not_found"}, func(t *testing.T, stale bool) outcome {
			f, req, _ := authorizedArchiveShareFixture(t)
			envelope(&req.WrappedKey, &req.WrappingAlg, stale)
			decision := *req.Decision
			req.Decision = nil
			prepared := HandleArchiveSharePrepare(f.deps, proto.ArchiveSharePrepareRequest{Request: req, TokenID: decision.TokenID, SessionIssuedAtNanos: 123})
			if !prepared.Success {
				t.Fatal(prepared.ErrorCode)
			}
			p := prepared.Data.(proto.ArchiveSharePrepareResponseData)
			decision.Challenge, decision.RequestDigest = p.Challenge, p.RequestDigest
			decision.Signature = f.sign(t, proto.ArchiveShareDecisionCanonical(decision))
			req.Decision = &decision
			code := HandleArchiveShareRewrap(f.deps, req).ErrorCode
			return outcome{code, consumed(HandleArchiveShareRewrap(f.deps, req))}
		}},
		{"archive_share_rewrap requester proof", outcome{"not_found", "consumed, key read, store unchanged"}, func(t *testing.T, stale bool) outcome {
			f, req, _ := authorizedArchiveShareFixture(t)
			probe := &archivePrivateReadProbe{SecretStore: f.store}
			f.deps.Store = probe
			proof := *req.Decision.RequesterProof
			envelope(&proof.WrappedKey, &proof.WrappingAlg, stale)
			req.Decision.RequesterProof = &proof
			req.Decision.Signature = f.sign(t, proto.ArchiveShareDecisionCanonical(*req.Decision))
			before := f.store.(*testdouble.MemorySecretStore).Snapshot()
			code := HandleArchiveShareRewrap(f.deps, req).ErrorCode
			left := "unused"
			if _, found := f.deps.ArchiveShareChallenges.Peek(req.Decision.Challenge, f.deps.Now()); !found {
				left = "consumed"
			}
			if probe.reads == 1 {
				left += ", key read"
			}
			// A proof that opened leaves a log checkpoint behind even when a
			// later check refuses it, so this is the refusal to open it.
			if reflect.DeepEqual(before, f.store.(*testdouble.MemorySecretStore).Snapshot()) {
				left += ", store unchanged"
			}
			return outcome{code, left}
		}},
		{"archive_share_open_proof", outcome{"crypto_failure", "replay: not_found"}, func(t *testing.T, stale bool) outcome {
			f := newProofFixture(t)
			req := f.request
			envelope(&req.WrappedKey, &req.WrappingAlg, stale)
			req = f.authorizeProof(t, req)
			code := HandleArchiveShareOpenProof(f.deps, req).ErrorCode
			return outcome{code, consumed(HandleArchiveShareOpenProof(f.deps, req))}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := c.run(t, false); got != c.want {
				t.Fatalf("a wrap that does not open: %+v, want %+v", got, c.want)
			}
			if got := c.run(t, true); got != c.want {
				t.Fatalf("another known label: %+v, want %+v", got, c.want)
			}
		})
	}
}

// rotationWithStaleLabel runs a prepared combine_to_staged after change was
// applied to its request.
func rotationWithStaleLabel(t *testing.T, change func(*proto.ArchiveRotationRequest)) struct{ code, left string } {
	t.Helper()
	c := newSupplementCase(t)
	rot := newRotationRun(t, c.f, c.split, c.f.archiveSourcePEM(t, c.split.OrgID))
	rot.addGrant(t, c.f.archive)
	change(&rot.req)
	decision := rot.decision(t)
	c.f.probe.private[config.OrgArchiveSessionPrivateKeyPrefix+c.split.OrgID] = true
	c.f.resetProbe()
	before := c.f.store.(*testdouble.MemorySecretStore).Snapshot()
	r := rot.run(decision)
	left := "unused"
	if _, found := c.f.deps.ArchiveRotationChallenges.Peek(decision.Challenge, c.f.deps.Now()); !found {
		left = "consumed"
	}
	if c.f.probe.privateReads > 0 {
		left += ", session key read"
	}
	if reflect.DeepEqual(before, c.f.store.(*testdouble.MemorySecretStore).Snapshot()) {
		left += ", store unchanged"
	}
	return struct{ code, left string }{r.ErrorCode, left}
}

// combine_to_staged answers every refusal after the challenge alike, so the
// label as the reason is visible only where the share and the grant are
// opened.
func TestRotationRefusesAnotherLabelAsTheLabel(t *testing.T) {
	session, source, target := labelTestKeyPair(t), labelTestKeyPair(t), labelTestKeyPair(t)
	public := func(pair *crypto.KeyPair) *crypto.PublicKey {
		key, err := crypto.ArchiveKey.ParsePublic(pair.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	split, err := crypto.SplitSecret([]byte(source.PrivateKey), 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	rows := make([]proto.RotationShare, len(split))
	for i, share := range split {
		wrappedKey, ciphertext, err := crypto.HybridWrap(public(session), crypto.SerializeShare(share))
		if err != nil {
			t.Fatal(err)
		}
		rows[i] = proto.RotationShare{Index: int(share.X), WrappedKey: wrappedKey, Ciphertext: ciphertext, WrappingAlg: envelopeLabel}
	}
	spki, err := crypto.RewrapKeyFingerprint(source.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	private, err := reconstructRotationSource([]byte(session.PrivateKey), rows, spki)
	if err != nil {
		t.Fatalf("labelled shares: %v", err)
	}
	rows[1].WrappingAlg = wrapLabel
	if _, err := reconstructRotationSource([]byte(session.PrivateKey), rows, spki); !errors.Is(err, crypto.ErrWrapAlgorithm) {
		t.Errorf("a share with a grant's label: %v", err)
	}

	gc := sessionGrantContext(testOrgA)
	wrapped, err := wrapGrant(public(source), sessionTestDEK(), gc)
	if err != nil {
		t.Fatal(err)
	}
	grant := proto.RotationGrant{GroupID: gc.GroupID, Version: gc.DekVersion, Policy: gc.Policy, Wrapped: base64.StdEncoding.EncodeToString(wrapped), WrappingAlg: wrapLabel}
	if _, err := rotateOneGrant(private, public(target), testOrgA, grant); err != nil {
		t.Fatalf("a labelled grant: %v", err)
	}
	grant.WrappingAlg = envelopeLabel
	if _, err := rotateOneGrant(private, public(target), testOrgA, grant); !errors.Is(err, crypto.ErrWrapAlgorithm) {
		t.Errorf("a grant with an envelope's label: %v", err)
	}
}

// The server labelled the requester proof, so an unknown label there is not
// the caller's malformed request: it keeps the action's refusal, and the
// share's key is still not read.
func TestUnknownRequesterProofLabelKeepsTheActionsRefusal(t *testing.T) {
	f, req, _ := authorizedArchiveShareFixture(t)
	probe := &archivePrivateReadProbe{SecretStore: f.store}
	f.deps.Store = probe
	good := *req.Decision.RequesterProof
	for _, label := range []string{"", "x", "rsa-pss-sha256", "ed25519"} {
		proof := good
		proof.WrappingAlg = label
		decision := *req.Decision
		decision.RequesterProof = &proof
		changed := req
		changed.Decision = &decision
		if r := HandleArchiveShareRewrap(f.deps, changed); r.Success || r.Data != nil || r.ErrorCode != string(errs.ErrCodeNotFound) || probe.reads != 0 {
			t.Fatalf("requester proof labelled %q: %s, %d key reads", label, r.ErrorCode, probe.reads)
		}
	}
	if r := HandleArchiveShareRewrap(f.deps, req); !r.Success {
		t.Fatalf("the refusals used up the challenge: %s", r.ErrorCode)
	}
}
