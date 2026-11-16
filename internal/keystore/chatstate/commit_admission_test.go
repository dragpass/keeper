package chatstate

import (
	"errors"
	"testing"
)

type refusingPendingAdmission struct {
	fakeCommitter
	checked bool
}

func (c *refusingPendingAdmission) ValidatePendingCommit(commit []byte, epoch uint64) error {
	c.checked = len(commit) > 0 && epoch == 5
	return ErrCommitUnauthorized
}

func TestAcceptedCommitRequiresPendingAdmissionBeforeApply(t *testing.T) {
	store, _ := newTestStore(t)
	seedGroupState(t, store, testConvA, 4, 2, 7)
	c := &refusingPendingAdmission{}
	beginForTest(t, store, testCommitA, c)
	before := readRecordForTest(t, store, testConvA)
	_, err := store.ConfirmCommit(testConvA, noWatermark, CommitOutcome{ClientCommitID: testCommitA, Kind: CommitAccepted}, c)
	if !errors.Is(err, ErrCommitUnauthorized) {
		t.Fatalf("pending admission bypassed: %v", err)
	}
	if !c.checked || c.applies != 0 {
		t.Fatal("admission did not run before apply")
	}
	rec := readRecordForTest(t, store, testConvA)
	if rec.Epoch != before.Epoch || rec.Pending == nil || rec.Pending.ClientCommitID != testCommitA {
		t.Fatal("refusal lost pending state or advanced epoch")
	}
}
