//go:build mls && cgo

// The succession rule at the receiver (chatstate/succession.go, design Q1,
// Q2), through real MLS: a member whose client skips its Keeper's checks
// builds a replace of Bob's leaf with Bob2's, and Carol's Keeper decides from
// the Commit alone, with the handovers its authenticated data carries.

package mls_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/chatstate"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/handlers"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/mls"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// sameAccount is a new machine of a's account: the account key pair and
// nothing else, as a password login would give it.
func sameAccount(t testing.TB, a *account) *account {
	t.Helper()
	b := newAccount(t, a.id)
	priv, err := keychain.GetPrivateKey(a.store)
	if err != nil {
		t.Fatal(err)
	}
	if err := testdouble.SaveActiveAccountKeys(b.store, &crypto.KeyPair{PrivateKey: priv, PublicKey: a.pem}, a.id); err != nil {
		t.Fatal(err)
	}
	b.pem, b.priv = a.pem, a.priv
	return b
}

type succession struct {
	g          groupOf
	bob, bob2  *account
	decl       proto.MLSLeafDeclaration
	bob2KP     []byte
	carol      *account
	carolS     *mls.Session
	carolStore *chatstate.Store
}

func newSuccession(t *testing.T) succession {
	t.Helper()
	g := newGroup(t)
	bob := newAccount(t, accountB)
	g.memberOf(t, bob, device1)
	carol := newAccount(t, accountC)
	carolS, carolStore := g.memberOf(t, carol, device1)
	bob2 := sameAccount(t, bob)
	decl := bob2.declare(t, device2, proto.MLSLeafReasonRotate, time.Now().Unix()+60)
	return succession{
		g: g, bob: bob, bob2: bob2, decl: decl, bob2KP: keyPackage(t, bob2.session(t)),
		carol: carol, carolS: carolS, carolStore: carolStore,
	}
}

// signedHandover is Bob's old device approving decl through its Keeper.
func (s succession) signedHandover(t *testing.T, decl proto.MLSLeafDeclaration) chatstate.LeafHandover {
	t.Helper()
	active, found, err := keychain.GetMLSLeafKey(s.bob.deps.Store)
	if err != nil || !found {
		t.Fatalf("bob's active leaf: found=%v err=%v", found, err)
	}
	oldFP, err := crypto.MLSLeafSignatureKeyFingerprint(active.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	resp := handlers.HandleMLSLeafHandoverSign(s.bob.deps, proto.MLSLeafHandoverSignRequest{
		AccountID: s.bob.id, OldSignatureKeyFingerprint: oldFP, NewDeclaration: decl, ExpiresAt: time.Now().Unix() + 600,
	})
	if !resp.Success {
		t.Fatalf("handover sign: %s", resp.Error)
	}
	w := resp.Data.(proto.MLSLeafHandoverSignResponseData).Handover
	sig, err := base64.StdEncoding.DecodeString(w.Signature)
	if err != nil {
		t.Fatal(err)
	}
	return chatstate.LeafHandover{
		AccountID: w.AccountID, OldDeviceID: w.OldDeviceID, OldFingerprint: w.OldSignatureKeyFP,
		NewDeviceID: w.NewDeviceID, NewFingerprint: w.NewSignatureKeyFP,
		IssuedAt: w.IssuedAt, ExpiresAt: w.ExpiresAt, Signature: sig,
	}
}

// craft is Alice's client building the replace straight on her session with
// the authenticated data it chooses.
func (s succession) craft(t *testing.T, ad []byte) []byte {
	t.Helper()
	roster, err := s.g.aliceS.Roster()
	if err != nil {
		t.Fatal(err)
	}
	var old []mls.Leaf
	for _, l := range roster {
		if a, _, _ := mls.ParseCredentialIdentity(l.Identity); a == accountB {
			old = append(old, l)
		}
	}
	if err := s.g.aliceS.ApproveRemovalsForTest(old); err != nil {
		t.Fatal(err)
	}
	if err := s.g.aliceS.SetNextCommitAADForTest(ad); err != nil {
		t.Fatal(err)
	}
	commit, _, _, err := s.g.aliceS.CommitReplaceMembersVerified(
		[]uint32{old[0].Index}, [][]byte{s.bob2KP}, trustAll{})
	if err != nil {
		t.Fatalf("the unchecking member could not build the replace: %v", err)
	}
	return commit
}

// carolReceives applies the Commit as the other tests in this package do,
// without the handshake log's epoch bookkeeping, which is not under test.
func (s succession) carolReceives(commit []byte) (chatstate.ReceiveResult, error) {
	// This MLS-layer fixture supplies an already verified admission time.
	// Cryptographic verification belongs to the handler tests.
	cipher := mls.NewCipher(s.carolS, s.carol.verifier())
	cipher.SetVerifiedAdmissionTime(time.Now().Unix())
	return s.carolStore.Receive(conv, noWatermark, chatstate.ReceiveRequest{Seq: 10, Message: commit}, cipher)
}

func encode(t *testing.T, hs ...chatstate.LeafHandover) []byte {
	t.Helper()
	ev := proto.MLSCommitEvidence{}
	for _, h := range hs {
		ev.Handovers = append(ev.Handovers, h.Wire())
	}
	ad, err := ev.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return ad
}

// The refusals: no handover, data that is not a handover, a handover the new
// leaf signed itself, and a genuine handover for another new leaf. Each
// blocks Carol at that epoch (unauthorized_commit, naming Alice); the record
// is not written, so the Commit is not applied.
func TestSuccession_AReceiverRefusesAnUnapprovedTakeover(t *testing.T) {
	for name, ad := range map[string]func(*testing.T, succession) []byte{
		"no handover":    func(*testing.T, succession) []byte { return nil },
		"not a handover": func(*testing.T, succession) []byte { return []byte(`{"v":1,"handovers":[]}`) },
		"signed by bob2": func(t *testing.T, s succession) []byte {
			h := s.signedHandover(t, s.decl)
			leaf, _, err := keychain.GetMLSLeafKey(s.bob2.store)
			if err != nil {
				t.Fatal(err)
			}
			h.Signature = ed25519Sign(leaf.SecretKey, chatstate.LeafHandoverCanonical(h))
			return encode(t, h)
		},
		"for another new leaf": func(t *testing.T, s succession) []byte {
			bob3 := sameAccount(t, s.bob)
			other := bob3.declare(t, "d3333333-3333-4333-8333-333333333333", proto.MLSLeafReasonRotate, time.Now().Unix()+120)
			return encode(t, s.signedHandover(t, other))
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSuccession(t)
			_, err := s.carolReceives(s.craft(t, ad(t, s)))
			var blocked *chatstate.SyncBlockedError
			if !errors.As(err, &blocked) || blocked.Block.Cause != chatstate.SyncBlockUnauthorizedCommit ||
				blocked.Block.CommitterAccountID != accountA {
				t.Fatalf("receive = %v; want an unauthorized_commit block naming alice", err)
			}
			// Not a latch (N3): the group is still there, at the epoch it
			// was on, and nothing new is sent on it.
			if _, err := s.carolStore.LoadGroupState(conv, noWatermark); err != nil {
				t.Fatalf("carol's group after the refusal: %v", err)
			}
		})
	}
}

// With Bob's old device's handover in the Commit, Carol applies it: Bob's old
// leaf is gone and Bob2's is in, under the same account.
func TestSuccession_AReceiverAppliesAnApprovedTakeover(t *testing.T) {
	s := newSuccession(t)
	if _, err := s.carolReceives(s.craft(t, encode(t, s.signedHandover(t, s.decl)))); err != nil {
		t.Fatalf("receive = %v", err)
	}
	roster, err := s.carolS.Roster()
	if err != nil {
		t.Fatal(err)
	}
	devices := map[string]bool{}
	for _, l := range roster {
		if a, d, _ := mls.ParseCredentialIdentity(l.Identity); a == accountB {
			devices[d] = true
		}
	}
	if !devices[device2] || devices[device1] || len(devices) != 1 {
		t.Fatalf("bob's leaves after the takeover = %v", devices)
	}
}

func ed25519Sign(secret []byte, message string) []byte {
	return ed25519.Sign(ed25519.PrivateKey(secret), []byte(message))
}

func TestSuccession_AdmissionWindowWithActualMLS(t *testing.T) {
	for _, tc := range []struct {
		name    string
		offset  int64
		missing bool
		allowed bool
	}{
		{"timely", 0, false, true}, {"before issue", -1, false, false}, {"deadline", 600, false, false}, {"missing", 0, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSuccession(t)
			h := s.signedHandover(t, s.decl)
			commit := s.craft(t, encode(t, h))
			at := h.IssuedAt + tc.offset
			if tc.name == "deadline" {
				at = h.ExpiresAt
			}
			if tc.missing {
				at = 0
			}
			own := mls.NewCipher(s.g.aliceS, s.g.alice.verifier())
			own.SetVerifiedAdmissionTime(at)
			epoch, err := s.g.aliceS.Epoch()
			if err != nil {
				t.Fatal(err)
			}
			if err = own.ValidatePendingCommit(commit, epoch+1); (err == nil) != tc.allowed {
				t.Fatalf("own pending: %v", err)
			}
			peer := mls.NewCipher(s.carolS, s.carol.verifier())
			peer.SetVerifiedAdmissionTime(at)
			peer.SetClock(func() time.Time { return time.Unix(h.ExpiresAt+86400, 0) })
			_, err = s.carolStore.Receive(conv, noWatermark, chatstate.ReceiveRequest{Seq: 10, Message: commit}, peer)
			if (err == nil) != tc.allowed {
				t.Fatalf("peer: %v", err)
			}
			if !tc.allowed {
				after, e := s.carolS.Epoch()
				if e != nil || after != epoch {
					t.Fatal("refusal moved peer epoch")
				}
			}
		})
	}
}

// A receiver whose clock is behind the signed admission time refuses the
// succession it judges at that time (lv97 review S2), and applies it once its
// clock reaches the admission time.
func TestSuccession_FutureAdmissionRefusedOnlyWhileAhead(t *testing.T) {
	s := newSuccession(t)
	h := s.signedHandover(t, s.decl)
	commit := s.craft(t, encode(t, h))
	at := h.IssuedAt + 10
	epoch, err := s.carolS.Epoch()
	if err != nil {
		t.Fatal(err)
	}
	ahead := mls.NewCipher(s.carolS, s.carol.verifier())
	ahead.SetVerifiedAdmissionTime(at)
	ahead.SetClock(func() time.Time { return time.Unix(at-1, 0) })
	_, err = s.carolStore.Receive(conv, noWatermark, chatstate.ReceiveRequest{Seq: 10, Message: commit}, ahead)
	// Retryable (lv97 review SF1): not a row refusal, so no sync_block names
	// the honest committer and sends are not stopped.
	var blocked *chatstate.SyncBlockedError
	if !errors.Is(err, chatstate.ErrAdmissionTimeAhead) || errors.As(err, &blocked) ||
		errors.Is(err, chatstate.ErrCommitUnauthorized) {
		t.Fatalf("a succession admitted ahead of the receiver's clock = %v; want ErrAdmissionTimeAhead", err)
	}
	if after, e := s.carolS.Epoch(); e != nil || after != epoch {
		t.Fatal("the refusal moved the receiver's epoch")
	}
	status, err := s.carolStore.Status(conv, noWatermark, ahead)
	if err != nil {
		t.Fatal(err)
	}
	if status.SyncBlock != nil || status.NeedsRekey {
		t.Fatalf("the refusal recorded a block or a latch: %+v", status)
	}
	caught := mls.NewCipher(s.carolS, s.carol.verifier())
	caught.SetVerifiedAdmissionTime(at)
	caught.SetClock(func() time.Time { return time.Unix(at, 0) })
	if _, err := s.carolStore.Receive(conv, noWatermark, chatstate.ReceiveRequest{Seq: 10, Message: commit}, caught); err != nil {
		t.Fatalf("the succession was refused once the clock reached the admission time: %v", err)
	}
}

// A handover outside its window at the signed admission time is an
// unauthorized Commit even while that time is ahead of the receiver's clock:
// waiting cannot make it valid, so it blocks as before (lv97 review SF1).
func TestSuccession_FutureAdmissionOutsideTheWindowStaysUnauthorized(t *testing.T) {
	for name, at := range map[string]func(chatstate.LeafHandover) int64{
		"after expiry": func(h chatstate.LeafHandover) int64 { return h.ExpiresAt },
		"before issue": func(h chatstate.LeafHandover) int64 { return h.IssuedAt - 1 },
	} {
		t.Run(name, func(t *testing.T) {
			s := newSuccession(t)
			h := s.signedHandover(t, s.decl)
			commit := s.craft(t, encode(t, h))
			admitted := at(h)
			ahead := mls.NewCipher(s.carolS, s.carol.verifier())
			ahead.SetVerifiedAdmissionTime(admitted)
			ahead.SetClock(func() time.Time { return time.Unix(admitted-1, 0) })
			_, err := s.carolStore.Receive(conv, noWatermark, chatstate.ReceiveRequest{Seq: 10, Message: commit}, ahead)
			var blocked *chatstate.SyncBlockedError
			if !errors.As(err, &blocked) || blocked.Block.Cause != chatstate.SyncBlockUnauthorizedCommit {
				t.Fatalf("receive = %v; want an unauthorized_commit block", err)
			}
		})
	}
}
