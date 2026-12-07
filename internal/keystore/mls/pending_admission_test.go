package mls

import (
	"encoding/binary"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/chatstate"
)

func pendingHeader(aad []byte) []byte {
	// Public member Commit header: group "g", epoch 4, sender index 0.
	b := []byte{0, 1, 0, 1, 1, 'g'}
	b = binary.BigEndian.AppendUint64(b, 4)
	b = append(b, 1, 0, 0, 0, 0, byte(len(aad)))
	b = append(b, aad...)
	return append(b, 3)
}

func TestPendingCommitEvidenceRequiresExactHeader(t *testing.T) {
	good := pendingHeader(nil)
	if _, err := pendingCommitEvidence(good, 5); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < len(good); n++ {
		if _, err := pendingCommitEvidence(good[:n], 5); err == nil {
			t.Fatalf("accepted truncated header of length %d", n)
		}
	}
	for _, index := range []int{1, 3, 14, len(good) - 1} {
		bad := append([]byte(nil), good...)
		bad[index] = 0xff
		if _, err := pendingCommitEvidence(bad, 5); err == nil {
			t.Fatalf("accepted invalid header field at %d", index)
		}
	}
	for _, epoch := range []uint64{0, 4, 6} {
		if _, err := pendingCommitEvidence(good, epoch); err == nil {
			t.Fatalf("accepted wrong produced epoch %d", epoch)
		}
	}
}

func TestValidatePendingCommitRefusesMalformedEvidence(t *testing.T) {
	c := &Cipher{}
	for _, aad := range [][]byte{[]byte(`{"v":2}`), []byte(`{"v":1,"unknown":true}`), []byte(`not-json`)} {
		if err := c.ValidatePendingCommit(pendingHeader(aad), 5); err != chatstate.ErrCommitUnauthorized {
			t.Fatalf("malformed evidence was not refused: %v", err)
		}
	}
	if err := c.ValidatePendingCommit(pendingHeader(nil), 5); err != nil {
		t.Fatalf("nonhandover Commit unnecessarily requires a receipt: %v", err)
	}
}
