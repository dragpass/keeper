package keychain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"

	"github.com/dragpass/keeper/config"
)

// The claim slot names are hashes, and no release platform's keyring can be
// listed through SecretStore, so Keeper records which holders claimed in each
// generation. The index stores holders, not slot names: cleanup derives every
// slot name from the index's own generation, so an earlier generation's index
// can never name a slot of the current generation.
const (
	// chatClaimIndexItemHolders bounds one index item: 24 holders of at most
	// 64 bytes encode to 1610 bytes, under ItemValueLimit.
	chatClaimIndexItemHolders = 24
	chatClaimHolderMaxBytes   = 64
	// chatClaimCleanupLimit bounds the generations whose cleanup is pending in
	// the chat login state. When a failing store keeps more, the oldest is
	// dropped and its slots stay behind, unreachable.
	chatClaimCleanupLimit = 8
)

var errInvalidChatClaimIndex = errors.New("invalid chat claim index")

func chatClaimSlot(generation, holder string) (string, error) {
	identity, err := json.Marshal([]string{"dragpass.chat-claim.v1", generation, holder})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(identity)
	return "chat_claim_v1_" + hex.EncodeToString(digest[:]), nil
}

func chatClaimIndexItem(generation string, n int) string {
	identity, _ := json.Marshal([]string{"dragpass.chat-claim-index.v1", generation})
	digest := sha256.Sum256(identity)
	return "chat_claim_index_v1_" + hex.EncodeToString(digest[:]) + "_" + strconv.Itoa(n)
}

func validChatClaimHolder(holder string) bool {
	if holder == "" || len(holder) > chatClaimHolderMaxBytes {
		return false
	}
	for i := 0; i < len(holder); i++ {
		c := holder[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// readChatClaimIndex returns the generation's indexed holders and the number
// of index items. Items are filled in order, so the first missing or
// partially filled item ends the index. Any malformed item is an error.
func readChatClaimIndex(store SecretStore, generation string) ([][]string, error) {
	var items [][]string
	for n := 0; ; n++ {
		raw, err := store.Get(config.Service, chatClaimIndexItem(generation, n))
		if errors.Is(err, ErrSecretNotFound) {
			return items, nil
		}
		if err != nil {
			return nil, err
		}
		var holders []string
		if err := json.Unmarshal([]byte(raw), &holders); err != nil {
			return nil, errInvalidChatClaimIndex
		}
		if len(holders) == 0 || len(holders) > chatClaimIndexItemHolders {
			return nil, errInvalidChatClaimIndex
		}
		for _, holder := range holders {
			if !validChatClaimHolder(holder) {
				return nil, errInvalidChatClaimIndex
			}
		}
		items = append(items, holders)
		if len(holders) < chatClaimIndexItemHolders {
			return items, nil
		}
	}
}

// indexChatClaimHolder records the holder before its slot is first written,
// so every slot Keeper creates is reachable by cleanup. The caller holds the
// personal key bundle lock. An error refuses the claim.
func indexChatClaimHolder(store SecretStore, generation, holder string) error {
	if !validChatClaimHolder(holder) {
		return errInvalidChatClaimIndex
	}
	items, err := readChatClaimIndex(store, generation)
	if err != nil {
		return err
	}
	for _, holders := range items {
		if slices.Contains(holders, holder) {
			return nil
		}
	}
	n, holders := len(items), []string{holder}
	if n > 0 && len(items[n-1]) < chatClaimIndexItemHolders {
		n--
		holders = append(items[n], holder)
	}
	raw, err := json.Marshal(holders)
	if err != nil {
		return err
	}
	return store.Set(config.Service, chatClaimIndexItem(generation, n), string(raw))
}

// removeChatClaimGeneration deletes an earlier generation's claim slots and
// then its index. It reports whether everything is gone; on false the
// generation stays pending and is retried at the next commit.
func removeChatClaimGeneration(store SecretStore, generation string) bool {
	items, err := readChatClaimIndex(store, generation)
	if err != nil {
		return false
	}
	for _, holders := range items {
		for _, holder := range holders {
			slot, err := chatClaimSlot(generation, holder)
			if err != nil || !deleteIfPresent(store, slot) {
				return false
			}
		}
	}
	// Delete the index from its last item down, so an interrupted pass still
	// leaves a readable prefix for the retry.
	for n := len(items) - 1; n >= 0; n-- {
		if !deleteIfPresent(store, chatClaimIndexItem(generation, n)) {
			return false
		}
	}
	return true
}

func deleteIfPresent(store SecretStore, account string) bool {
	err := store.Delete(config.Service, account)
	return err == nil || errors.Is(err, ErrSecretNotFound)
}

// cleanupChatClaims runs after the new generation is durable. It never
// returns an error: a slot left behind is unreachable because its generation
// is refused before any slot is read.
func cleanupChatClaims(store SecretStore, state ChatLoginState) {
	var pending []string
	for _, generation := range state.ClaimCleanup {
		if generation == state.Generation || generation == "" {
			continue
		}
		if !removeChatClaimGeneration(store, generation) {
			pending = append(pending, generation)
		}
	}
	if slices.Equal(pending, state.ClaimCleanup) {
		return
	}
	state.ClaimCleanup = pending
	_ = saveChatLogin(store, state)
}

// queueChatClaimCleanup adds the generation being replaced to the pending
// cleanup list, keeping at most chatClaimCleanupLimit entries.
func queueChatClaimCleanup(pending []string, generation string) []string {
	if generation == "" || slices.Contains(pending, generation) {
		return pending
	}
	pending = append(slices.Clone(pending), generation)
	if len(pending) > chatClaimCleanupLimit {
		pending = pending[len(pending)-chatClaimCleanupLimit:]
	}
	return pending
}
