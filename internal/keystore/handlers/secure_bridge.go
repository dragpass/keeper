// Secure Keychain-to-memory bridge helpers.

package handlers

import (
	"encoding/base64"

	"github.com/awnumar/memguard"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/secure"
)

// GetSigningPrivateKeySecure retrieves the account's signing private key from
// keychain, copies it into a memguard LockedBuffer, and wipes the original Go
// string copy. Caller MUST call buf.Destroy() when done.
func GetSigningPrivateKeySecure(store keychain.SecretStore) (*memguard.LockedBuffer, error) {
	pemStr, err := keychain.GetSigningPrivateKeyForUse(store)
	if err != nil {
		return nil, err
	}

	buf := memguard.NewBufferFromBytes([]byte(pemStr))
	// Overwrite the Go string's backing byte slice as best-effort
	secure.WipeString(&pemStr)

	return buf, nil
}

// GetEncryptionPrivateKeySecure is the same for the account's encryption
// private key.
func GetEncryptionPrivateKeySecure(store keychain.SecretStore) (*memguard.LockedBuffer, error) {
	pemStr, err := keychain.GetEncryptionPrivateKeyForUse(store)
	if err != nil {
		return nil, err
	}

	buf := memguard.NewBufferFromBytes([]byte(pemStr))
	secure.WipeString(&pemStr)

	return buf, nil
}

// getArchiveSlotPrivateKeySecure is the same as GetSigningPrivateKeySecure but for an
// org archive slot, device-wide or org-scoped. Returns keychain.ErrSecretNotFound
// (→ not_found) when the slot is empty.
func getArchiveSlotPrivateKeySecure(store keychain.SecretStore, slot keychain.ArchiveKeySlot) (*memguard.LockedBuffer, error) {
	pemStr, err := slot.GetPrivate(store)
	if err != nil {
		return nil, err
	}
	if pemStr == "" {
		return nil, keychain.ErrSecretNotFound
	}

	buf := memguard.NewBufferFromBytes([]byte(pemStr))
	secure.WipeString(&pemStr)

	return buf, nil
}

// GetAccountArchivePrivateKeySecure is the same as getArchiveSlotPrivateKeySecure
// but for the per-account archive receiving-key slot. Returns
// keychain.ErrSecretNotFound (→ not_found) when the account slot is empty.
func GetAccountArchivePrivateKeySecure(store keychain.SecretStore) (*memguard.LockedBuffer, error) {
	pemStr, err := keychain.GetAccountArchivePrivateKey(store)
	if err != nil {
		return nil, err
	}

	buf := memguard.NewBufferFromBytes([]byte(pemStr))
	secure.WipeString(&pemStr)

	return buf, nil
}

// openWithEncryptionKey decrypts with the encryption private key in a
// LockedBuffer. The caller keeps the buffer and zeroizes the result.
func openWithEncryptionKey(privKeyBuf *memguard.LockedBuffer, encryptedData []byte, wrappingAlg string, gc *proto.GrantContext) ([]byte, error) {
	privateKey, err := crypto.AccountEncryptionKey.ParsePrivate(string(privKeyBuf.Bytes()))
	if err != nil {
		return nil, err
	}
	defer privateKey.Wipe()
	return unwrapGrant(privateKey, encryptedData, wrappingAlg, gc)
}

// DecryptToSecureBuf decrypts data and returns the plaintext in a LockedBuffer.
// The raw decrypted bytes are wiped immediately after copying into protected memory.
func DecryptToSecureBuf(privateKey crypto.Unwrapper, encryptedData []byte) (*memguard.LockedBuffer, error) {
	plainBytes, err := crypto.DecryptData(privateKey, encryptedData)
	if err != nil {
		return nil, err
	}

	buf := memguard.NewBufferFromBytes(plainBytes)
	secure.Zeroize(plainBytes)

	return buf, nil
}

// SignDataSecure signs data using an account signing key from a LockedBuffer.
// Returns base64-encoded signature.
func SignDataSecure(privKeyBuf *memguard.LockedBuffer, data string) (string, error) {
	privateKey, err := crypto.AccountSigningKey.ParsePrivate(string(privKeyBuf.Bytes()))
	if err != nil {
		return "", err
	}
	defer privateKey.Wipe()

	sigBytes, err := crypto.SignData(privateKey, data)
	if err != nil {
		return "", err
	}

	return base64.StdEncoding.EncodeToString(sigBytes), nil
}

// ────────────────────────────────────────────────────────────────────────
// Lowercase aliases — handlers/ package internals.
//
// Other handler files that import this file call these via shorter names.
// ────────────────────────────────────────────────────────────────────────

func getSigningPrivateKeySecure(store keychain.SecretStore) (*memguard.LockedBuffer, error) {
	return GetSigningPrivateKeySecure(store)
}

func getEncryptionPrivateKeySecure(store keychain.SecretStore) (*memguard.LockedBuffer, error) {
	return GetEncryptionPrivateKeySecure(store)
}

func decryptToSecureBuf(privateKey crypto.Unwrapper, encryptedData []byte) (*memguard.LockedBuffer, error) {
	return DecryptToSecureBuf(privateKey, encryptedData)
}

func signDataSecure(privKeyBuf *memguard.LockedBuffer, data string) (string, error) {
	return SignDataSecure(privKeyBuf, data)
}
