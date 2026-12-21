package handlers

import (
	"bytes"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// lv207: a handle keeps a raw Group DEK in memory until its TTL. A device
// sign-out closes every handle whatever its keyring write does, and a closed
// handle leaves no pending challenge bound to it in any store.

func TestDeviceSignout_FailedKeyringWriteStillClosesTheHandles(t *testing.T) {
	deps, _, store := newTestDeps(t)
	if err := keychain.SavePersonalDeviceWrappedDEK(store, "wrapped"); err != nil {
		t.Fatal(err)
	}
	handle, _, err := deps.GroupSessions.Open(bytes.Repeat([]byte{7}, 32))
	if err != nil {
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
}

func TestGroupSessionClosePurgesPendingRewrapChallenge(t *testing.T) {
	deps, _, _ := newTestDeps(t)
	deps.GroupRewrapChallenges = NewGroupRewrapChallengeStore()
	now := deps.Now()
	handle := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	other := "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
	if err := deps.GroupRewrapChallenges.Put("closed", groupRewrapContext{groupHandle: handle}, now); err != nil {
		t.Fatal(err)
	}
	if err := deps.GroupRewrapChallenges.Put("kept", groupRewrapContext{groupHandle: other}, now); err != nil {
		t.Fatal(err)
	}

	if resp := HandleGroupSessionClose(deps, proto.GroupSessionCloseRequest{GroupHandle: handle}); !resp.Success {
		t.Fatalf("close handle: %s", resp.Error)
	}
	if _, ok := deps.GroupRewrapChallenges.Peek("closed", now); ok {
		t.Fatal("a closed Group handle retained a rewrap challenge")
	}
	if _, ok := deps.GroupRewrapChallenges.Peek("kept", now); !ok {
		t.Fatal("the close purged the rewrap challenge of another handle")
	}
}

func TestDeviceSignout_PurgesTheChallengesOfEveryClosedHandle(t *testing.T) {
	deps, _, _ := newTestDeps(t)
	deps.GroupDisplayChallenges = NewGroupDisplayChallengeStore()
	deps.ChangeBaselineChallenges = NewGroupDisplayChallengeStore()
	deps.ChangeCompareChallenges = NewGroupDisplayChallengeStore()
	deps.GroupRewrapChallenges = NewGroupRewrapChallengeStore()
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
	put(deps.GroupRewrapChallenges.Put("rewrap", groupRewrapContext{groupHandle: first}, now))

	if resp := HandleDeviceSignout(deps, proto.DeviceSignoutRequest{}); !resp.Success {
		t.Fatal(resp.Error)
	}
	left := map[string]int{
		"message":  deps.MessageChallenges.Len(),
		"display":  deps.GroupDisplayChallenges.Len(),
		"baseline": deps.ChangeBaselineChallenges.Len(),
		"compare":  deps.ChangeCompareChallenges.Len(),
		"rewrap":   deps.GroupRewrapChallenges.Len(),
	}
	for store, n := range left {
		if n != 0 {
			t.Errorf("%d %s challenge(s) outlived the handles a sign-out closed", n, store)
		}
	}
}
