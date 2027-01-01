// crashpoint.go — named points inside the promotion of staged account keys
// where the kill harness (internal/keystore/killharness) can stop a real
// Keeper process. Without the keeper_killseam build tag crashAt does nothing
// and no environment variable is read; no release build carries the tag.

package keychain

import "strconv"

// AccountKeyPromotionWrites is how many items a promotion writes.
const AccountKeyPromotionWrites = 4

// CrashAccountKeyPromotionAfter — staged account keys are being promoted:
// this many of the active items are written, the rest and the session code
// are not, and the staged slot is still there.
func CrashAccountKeyPromotionAfter(written int) string {
	return "account-key-promotion.after-" + strconv.Itoa(written)
}

var crashAt = func(point string) {}
