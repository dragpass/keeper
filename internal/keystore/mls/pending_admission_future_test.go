package mls

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/chatstate"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// pendingHeaderLong is pendingHeader with a two-byte length, for evidence
// documents longer than 63 bytes.
func pendingHeaderLong(t *testing.T, aad []byte) []byte {
	t.Helper()
	if len(aad) < 1<<6 || len(aad) >= 1<<14 {
		t.Fatalf("aad length %d needs another varint width", len(aad))
	}
	b := []byte{0, 1, 0, 1, 1, 'g'}
	b = binary.BigEndian.AppendUint64(b, 4)
	b = append(b, 1, 0, 0, 0, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(aad))|0x4000)
	b = append(b, aad...)
	return append(b, 3)
}

func handoverEvidence(t *testing.T, issuedAt int64) []byte {
	t.Helper()
	oldPub, oldPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	newPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	fp := func(k ed25519.PublicKey) string { s := sha256.Sum256(k); return hex.EncodeToString(s[:]) }
	h := chatstate.LeafHandover{
		AccountID: "b2222222-2222-4222-8222-222222222222", OldDeviceID: "d1111111-1111-4111-8111-111111111111",
		OldFingerprint: fp(oldPub), NewDeviceID: "d2222222-2222-4222-8222-222222222222", NewFingerprint: fp(newPub),
		IssuedAt: issuedAt, ExpiresAt: issuedAt + chatstate.HandoverMaxSeconds,
	}
	h.Signature = ed25519.Sign(oldPriv, []byte(chatstate.LeafHandoverCanonical(h)))
	ad, err := proto.MLSCommitEvidence{Handovers: []proto.MLSLeafHandover{h.Wire()}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return ad
}

// A future admission time is refused only where it judges a handover
// succession (lv97 review S2): a Keeper clock slightly behind the database
// must not stall Commits that carry no handover.
func TestValidatePendingCommitRefusesAFutureAdmissionOnlyForAHandover(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := &Cipher{}
	c.SetClock(func() time.Time { return now })

	c.SetVerifiedAdmissionTime(now.Unix() + 5)
	if err := c.ValidatePendingCommit(pendingHeader(nil), 5); err != nil {
		t.Fatalf("a Commit without a handover was refused for a future admission time: %v", err)
	}
	withHandover := pendingHeaderLong(t, handoverEvidence(t, now.Unix()-60))
	// Valid at the admission time, which this clock has not reached: a
	// retryable refusal, never an unauthorized Commit (lv97 review SF1).
	if err := c.ValidatePendingCommit(withHandover, 5); err != chatstate.ErrAdmissionTimeAhead {
		t.Fatalf("a handover judged at a future admission time = %v; want ErrAdmissionTimeAhead", err)
	}
	// Outside its window at the admission time, ahead or not: unauthorized.
	expired := pendingHeaderLong(t, handoverEvidence(t, now.Unix()+5-chatstate.HandoverMaxSeconds))
	if err := c.ValidatePendingCommit(expired, 5); err != chatstate.ErrCommitUnauthorized {
		t.Fatalf("a handover expired at a future admission time = %v; want ErrCommitUnauthorized", err)
	}
	notYetIssued := pendingHeaderLong(t, handoverEvidence(t, now.Unix()+6))
	if err := c.ValidatePendingCommit(notYetIssued, 5); err != chatstate.ErrCommitUnauthorized {
		t.Fatalf("a handover issued after a future admission time = %v; want ErrCommitUnauthorized", err)
	}
	unclocked := &Cipher{}
	unclocked.SetVerifiedAdmissionTime(now.Unix())
	if err := unclocked.ValidatePendingCommit(withHandover, 5); err != chatstate.ErrCommitUnauthorized {
		t.Fatalf("a handover without a clock = %v; want ErrCommitUnauthorized", err)
	}

	c.SetVerifiedAdmissionTime(now.Unix())
	if err := c.ValidatePendingCommit(withHandover, 5); err != nil {
		t.Fatalf("a handover admitted now was refused: %v", err)
	}
}

func TestJudgedAuthorityDropsAFutureAdmissionTime(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := &Cipher{}
	c.SetClock(func() time.Time { return now })
	c.SetVerifiedAdmissionTime(now.Unix() - 1)
	if got := c.judgedAuthority().VerifiedAdmissionAt; got != now.Unix()-1 {
		t.Fatalf("a past admission time = %d; want it kept", got)
	}
	c.SetVerifiedAdmissionTime(now.Unix() + 1)
	if got := c.judgedAuthority().VerifiedAdmissionAt; got != 0 {
		t.Fatalf("a future admission time = %d; want 0 (no handover valid at it)", got)
	}
	unclocked := &Cipher{}
	unclocked.SetVerifiedAdmissionTime(now.Unix())
	if got := unclocked.judgedAuthority().VerifiedAdmissionAt; got != 0 {
		t.Fatalf("an admission time without a clock = %d; want 0", got)
	}
}
