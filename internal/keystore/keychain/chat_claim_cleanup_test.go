package keychain

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/dragpass/keeper/config"
)

const cleanupTestAccount = "11111111-1111-4111-8111-111111111111"

// commitGenerationForTest prepares and commits one chat login intent on top
// of the current generation and returns the new generation.
func commitGenerationForTest(t *testing.T, store SecretStore, intent string) string {
	t.Helper()
	state, err := ReadChatLogin(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := PrepareChatLogin(store, intent, state.Generation, state.PreparationSequence); err != nil {
		t.Fatal(err)
	}
	committed, _, err := CommitChatLogin(store, intent, cleanupTestAccount, "alice")
	if err != nil {
		t.Fatal(err)
	}
	return committed.Generation
}

// itemsWithPrefix lists the store's account names under config.Service that
// start with prefix.
func itemsWithPrefix(store *MemorySecretStore, prefix string) []string {
	var names []string
	for key := range store.Snapshot() {
		account, ok := strings.CutPrefix(key, config.Service+"|")
		if ok && strings.HasPrefix(account, prefix) {
			names = append(names, account)
		}
	}
	return names
}

func claimHolders(t *testing.T, store SecretStore, generation string, holders int) {
	t.Helper()
	for i := 0; i < holders; i++ {
		if err := ConsumeChatClaim(store, generation, fmt.Sprintf("holder-%022d", i), 1); err != nil {
			t.Fatalf("claim %d refused: %v", i, err)
		}
	}
}

func TestNewChatGenerationRemovesEarlierClaimSlots(t *testing.T) {
	store := NewMemorySecretStore()
	first := commitGenerationForTest(t, store, "AAAAAAAAAAAAAAAAAAAAAA")
	// More holders than one index item holds, so the index spans items.
	claimHolders(t, store, first, 30)
	if got := len(itemsWithPrefix(store, "chat_claim_v1_")); got != 30 {
		t.Fatalf("expected 30 claim slots, got %d", got)
	}
	second := commitGenerationForTest(t, store, "BBBBBBBBBBBBBBBBBBBBBB")
	if left := itemsWithPrefix(store, "chat_claim_v1_"); len(left) != 0 {
		t.Fatalf("earlier generation left %d claim slots", len(left))
	}
	if left := itemsWithPrefix(store, "chat_claim_index_v1_"); len(left) != 0 {
		t.Fatalf("earlier generation left %d index items", len(left))
	}
	if err := ConsumeChatClaim(store, first, "holder-0000000000000000000000", 2); !errors.Is(err, ErrChatLoginStale) {
		t.Fatal("claim for the earlier generation was not refused")
	}
	claimHolders(t, store, second, 1)
	if err := ConsumeChatClaim(store, second, "holder-0000000000000000000000", 1); !errors.Is(err, ErrChatLoginStale) {
		t.Fatal("equal claim in the new generation was admitted")
	}
}

// claimDeleteFault refuses every Delete while armed, like a keyring that
// answers an OS error.
type claimDeleteFault struct {
	SecretStore
	armed bool
}

func (s *claimDeleteFault) Delete(service, account string) error {
	if s.armed {
		return errors.New("keyring delete failed")
	}
	return s.SecretStore.Delete(service, account)
}

func TestClaimSlotDeleteFailureNeitherBlocksCommitNorAdmitsStaleClaims(t *testing.T) {
	store := NewMemorySecretStore()
	first := commitGenerationForTest(t, store, "AAAAAAAAAAAAAAAAAAAAAA")
	claimHolders(t, store, first, 3)
	fault := &claimDeleteFault{SecretStore: store, armed: true}
	second := commitGenerationForTest(t, fault, "BBBBBBBBBBBBBBBBBBBBBB")
	state, err := ReadChatLogin(store)
	if err != nil || state.Generation != second || state.Committing {
		t.Fatal("delete failure blocked the commit")
	}
	if got := len(itemsWithPrefix(store, "chat_claim_v1_")); got != 3 {
		t.Fatalf("expected the 3 undeletable slots to remain, got %d", got)
	}
	for _, sequence := range []uint64{1, 2} {
		if err := ConsumeChatClaim(fault, first, "holder-0000000000000000000000", sequence); !errors.Is(err, ErrChatLoginStale) {
			t.Fatal("a slot left behind admitted a claim for its earlier generation")
		}
	}
	claimHolders(t, fault, second, 1)
	fault.armed = false
	third := commitGenerationForTest(t, fault, "CCCCCCCCCCCCCCCCCCCCCC")
	if left := itemsWithPrefix(store, "chat_claim_v1_"); len(left) != 0 {
		t.Fatalf("the next commit did not retry the cleanup: %d slots left", len(left))
	}
	if left := itemsWithPrefix(store, "chat_claim_index_v1_"); len(left) != 0 {
		t.Fatalf("%d index items left", len(left))
	}
	state, err = ReadChatLogin(store)
	if err != nil || state.Generation != third || len(state.ClaimCleanup) != 0 {
		t.Fatal("completed cleanup stayed pending")
	}
}

// commitSetFault refuses the failAt-th Set without writing it.
type commitSetFault struct {
	SecretStore
	sets, failAt int
}

func (s *commitSetFault) Set(service, account, value string) error {
	s.sets++
	if s.sets == s.failAt {
		return errors.New("keyring write failed")
	}
	return s.SecretStore.Set(service, account, value)
}

func claimSlotValues(store *MemorySecretStore) map[string]string {
	values := map[string]string{}
	for key, value := range store.Snapshot() {
		if strings.Contains(key, "|chat_claim_") {
			values[key] = value
		}
	}
	return values
}

func TestCurrentClaimFencesSurviveACommitThatFailsMidway(t *testing.T) {
	for failAt := 1; ; failAt++ {
		store := NewMemorySecretStore()
		first := commitGenerationForTest(t, store, "AAAAAAAAAAAAAAAAAAAAAA")
		claimHolders(t, store, first, 3)
		before := claimSlotValues(store)
		state, _ := ReadChatLogin(store)
		if err := PrepareChatLogin(store, "BBBBBBBBBBBBBBBBBBBBBB", first, state.PreparationSequence); err != nil {
			t.Fatal(err)
		}
		fault := &commitSetFault{SecretStore: store, failAt: failAt}
		_, _, err := CommitChatLogin(fault, "BBBBBBBBBBBBBBBBBBBBBB", cleanupTestAccount, "alice")
		if err == nil {
			if failAt == 1 {
				t.Fatal("no write failure was injected")
			}
			return
		}
		after := claimSlotValues(store)
		if len(after) != len(before) {
			t.Fatalf("failing write %d removed current claim fences", failAt)
		}
		for key, value := range before {
			if after[key] != value {
				t.Fatalf("failing write %d changed a current claim fence", failAt)
			}
		}
	}
}

var corruptClaimIndexValues = []string{
	"garbage", "[]", "{}", `[""]`, `["bad holder"]`, `["../chat_login_fence_v1"]`,
	`["` + strings.Repeat("a", 65) + `"]`,
	`[` + strings.Repeat(`"a",`, chatClaimIndexItemHolders) + `"a"]`,
}

func TestCorruptClaimIndexRefusesANewHolderClaim(t *testing.T) {
	for _, corrupt := range corruptClaimIndexValues {
		store := NewMemorySecretStore()
		generation := commitGenerationForTest(t, store, "AAAAAAAAAAAAAAAAAAAAAA")
		if err := store.Set(config.Service, chatClaimIndexItem(generation, 0), corrupt); err != nil {
			t.Fatal(err)
		}
		if err := ConsumeChatClaim(store, generation, "holder-0000000000000000000000", 1); err == nil {
			t.Fatalf("claim admitted over corrupt index %q", corrupt)
		}
		if got := len(itemsWithPrefix(store, "chat_claim_v1_")); got != 0 {
			t.Fatalf("claim slot written over corrupt index %q", corrupt)
		}
	}
}

func TestCorruptEarlierClaimIndexDoesNotBlockCommit(t *testing.T) {
	for _, corrupt := range corruptClaimIndexValues {
		store := NewMemorySecretStore()
		first := commitGenerationForTest(t, store, "AAAAAAAAAAAAAAAAAAAAAA")
		claimHolders(t, store, first, 2)
		if err := store.Set(config.Service, chatClaimIndexItem(first, 0), corrupt); err != nil {
			t.Fatal(err)
		}
		second := commitGenerationForTest(t, store, "BBBBBBBBBBBBBBBBBBBBBB")
		if got := len(itemsWithPrefix(store, "chat_claim_v1_")); got != 2 {
			t.Fatalf("corrupt index %q: expected its 2 slots left behind, got %d", corrupt, got)
		}
		if _, err := store.Get(config.Service, chatLoginSlot); err != nil {
			t.Fatal(err)
		}
		if err := ConsumeChatClaim(store, first, "holder-0000000000000000000000", 2); !errors.Is(err, ErrChatLoginStale) {
			t.Fatalf("corrupt index %q: earlier generation claim admitted", corrupt)
		}
		claimHolders(t, store, second, 1)
	}
}

func TestPendingClaimCleanupIsBounded(t *testing.T) {
	store := NewMemorySecretStore()
	fault := &claimDeleteFault{SecretStore: store, armed: true}
	var generations []string
	for i := 0; i < chatClaimCleanupLimit+4; i++ {
		generation := commitGenerationForTest(t, fault, fmt.Sprintf("AAAAAAAAAAAAAAAAAAAA%02d", i))
		claimHolders(t, fault, generation, 1)
		generations = append(generations, generation)
	}
	state, err := ReadChatLogin(store)
	if err != nil {
		t.Fatal(err)
	}
	earlier := generations[:len(generations)-1]
	if !slices.Equal(state.ClaimCleanup, earlier[len(earlier)-chatClaimCleanupLimit:]) {
		t.Fatalf("pending cleanup not bounded to the newest %d generations: %d kept", chatClaimCleanupLimit, len(state.ClaimCleanup))
	}
}

// indexWriteFault stores the index item but answers an error, once.
type indexWriteFault struct {
	SecretStore
	armed bool
}

func (s *indexWriteFault) Set(service, account, value string) error {
	if s.armed && strings.HasPrefix(account, "chat_claim_index_v1_") {
		s.armed = false
		_ = s.SecretStore.Set(service, account, value)
		return errors.New("lost write answer")
	}
	return s.SecretStore.Set(service, account, value)
}

func TestClaimIndexLostWriteAnswerRefusesAndRetriesWithoutDuplicates(t *testing.T) {
	store := NewMemorySecretStore()
	generation := commitGenerationForTest(t, store, "AAAAAAAAAAAAAAAAAAAAAA")
	fault := &indexWriteFault{SecretStore: store, armed: true}
	if err := ConsumeChatClaim(fault, generation, "holder-0000000000000000000000", 1); err == nil {
		t.Fatal("claim admitted although its index write failed")
	}
	if got := len(itemsWithPrefix(store, "chat_claim_v1_")); got != 0 {
		t.Fatal("slot written before its index")
	}
	if err := ConsumeChatClaim(fault, generation, "holder-0000000000000000000000", 1); err != nil {
		t.Fatal(err)
	}
	items, err := readChatClaimIndex(store, generation)
	if err != nil || len(items) != 1 || len(items[0]) != 1 {
		t.Fatal("retry duplicated the index entry")
	}
}
