//go:build !linux || keeper_e2e

package keychain

// UseSecretService selects Keeper's own Secret Service client on Linux
// release builds (keyring_linux_release.go). Other platforms and the
// keeper_e2e mock keyring have nothing to select.
func UseSecretService() {}
