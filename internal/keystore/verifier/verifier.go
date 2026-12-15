// Server signature verification boundary.

package verifier

import (
	"time"

	"github.com/dragpass/keeper/internal/keystore/keychain"
)

// ServerKeyVerifier is the contract for verifying a signature over a
// challenge_token using a server public key. server_key_version=0 means the
// active version of the installed set.
//
// Return errors:
//   - nil: verification succeeded
//   - non-nil: failure in one of the steps (key lookup / parse / decode /
//     RSA-PSS verify). Preserves the existing VerifyServerSig error prefixes
//     ("failed to get server public key:" / "server signature verification
//     failed:" etc.) so external regression patterns do not break.
type ServerKeyVerifier interface {
	Verify(token string, sigB64 string, serverKeyVersion uint) error
}

// DefaultServerKeyVerifier reads versioned keys from the secret store and
// judges each entry's window at Now (nil means time.Now; tests inject a
// clock).
type DefaultServerKeyVerifier struct {
	Store keychain.SecretStore
	Now   func() time.Time
}

func NewDefaultServerKeyVerifier(store keychain.SecretStore) DefaultServerKeyVerifier {
	return DefaultServerKeyVerifier{Store: store}
}

func (v DefaultServerKeyVerifier) Verify(token string, sigB64 string, serverKeyVersion uint) error {
	now := time.Now
	if v.Now != nil {
		now = v.Now
	}
	return VerifyServerSig(v.Store, token, sigB64, serverKeyVersion, now())
}
