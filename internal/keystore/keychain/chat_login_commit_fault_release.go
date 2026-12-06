//go:build !keeper_e2e

package keychain

// A release build has no commit fault; chat_login_commit_fault_e2e.go holds
// the keeper_e2e one.
func interruptChatLoginCommit() error { return nil }
