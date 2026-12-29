package handlers

import (
	"bytes"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/testdouble"
)

// lv207: a handle keeps a raw Group DEK in memory until its TTL. A device
// sign-out closes every handle whatever its keyring write does, and a closed
// handle leaves no pending challenge bound to it in any store.

func TestDeviceSignout_FailedKeyringWriteStillClosesTheHandles(t *testing.T) {
	deps, _, store := newTestDeps(t)
	if err := testdouble.SeedPersonalDeviceWrappedDEK(store, "wrapped"); err != nil {
		t.Fatal(err)
	}
	handle, _, err := deps.GroupSessions.Open(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := deps.MessageChallenges.Put("pending", messageDisplayContext{groupHandle: handle}, deps.Now()); err != nil {
		t.Fatal(err)
	}
	deps.Store = failingDeleteStore{store}

	resp := HandleDeviceSignout(deps, proto.DeviceSignoutRequest{})
	if resp.Success || resp.ErrorCode != string(errs.ErrCodeStorageFailure) {
		t.Fatalf("signout = %+v, want storage_failure", resp)
	}
	if err := deps.GroupSessions.Use(handle, func([]byte) error { return nil }); err == nil {
		t.Fatal("a group session handle survived a sign-out whose keyring write failed")
	}
	if n := deps.MessageChallenges.Len(); n != 0 {
		t.Fatalf("%d challenge(s) of a closed handle survived a sign-out whose keyring write failed", n)
	}
}

func TestDeviceSignout_PurgesTheChallengesOfEveryClosedHandle(t *testing.T) {
	deps, _, _ := newTestDeps(t)
	deps.GroupDisplayChallenges = NewGroupDisplayChallengeStore()
	deps.ChangeBaselineChallenges = NewGroupDisplayChallengeStore()
	deps.ChangeCompareChallenges = NewGroupDisplayChallengeStore()
	now := deps.Now()
	first, _, err := deps.GroupSessions.Open(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := deps.GroupSessions.Open(bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	put := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	put(deps.MessageChallenges.Put("message", messageDisplayContext{groupHandle: first}, now))
	put(deps.GroupDisplayChallenges.Put("display", groupDisplayContext{groupHandle: second}, now))
	put(deps.ChangeBaselineChallenges.Put("baseline", groupDisplayContext{groupHandle: first}, now))
	put(deps.ChangeCompareChallenges.Put("compare", groupDisplayContext{groupHandle: second}, now))

	if resp := HandleDeviceSignout(deps, proto.DeviceSignoutRequest{}); !resp.Success {
		t.Fatal(resp.Error)
	}
	left := map[string]int{
		"message":  deps.MessageChallenges.Len(),
		"display":  deps.GroupDisplayChallenges.Len(),
		"baseline": deps.ChangeBaselineChallenges.Len(),
		"compare":  deps.ChangeCompareChallenges.Len(),
	}
	for store, n := range left {
		if n != 0 {
			t.Errorf("%d %s challenge(s) outlived the handles a sign-out closed", n, store)
		}
	}
}
