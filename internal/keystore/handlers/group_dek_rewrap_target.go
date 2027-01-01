// group_dek_rewrap_target.go — which key a Group DEK is wrapped to for an
// account.
//
// A request names an account's signing key, the identity the peer key pin
// knows, and the wrap goes to the account's encryption key. For a peer, that
// is the key the request carries, and only once the peer's signing key is
// shown to vouch for it. For this Keeper's own account it is the key in its
// own keychain, whatever the request carries.
//
// A wrap that names no account has no pin to consult, so the only key it may
// target is this Keeper's own. Accepting any other key there would let
// whoever speaks to the Keeper over Native Messaging receive the Group DEK
// under a key it holds and open bound tokens offline, outside every expiry
// and display decision Keeper enforces.
//
// Contract: docs/protocol.md "Group DEK rewrap targets" and "An account's two
// keys".

package handlers

import (
	"errors"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// namedRecipient is an account as a wrap request names it.
type namedRecipient struct {
	accountID              string
	publicKey              string
	encryptionPublicKey    string
	encryptionKeySignature string
}

// accountRecipient is an account a Group DEK is wrapped for.
type accountRecipient struct {
	named namedRecipient
	// own is this Keeper's encryption key when the recipient is its own
	// account, and nil for a peer.
	own *crypto.EncryptionPublicKey
}

// encryptionKey is the key to wrap to. For a peer it exists only with a
// statement that verifies under the signing key the request names; the caller
// has judged that key against the pin.
func (r accountRecipient) encryptionKey() (*crypto.EncryptionPublicKey, error) {
	if r.own != nil {
		return r.own, nil
	}
	return proto.VerifyAccountEncryptionKey(r.named.accountID, r.named.publicKey,
		r.named.encryptionPublicKey, string(crypto.AccountEncryptionKey.Algorithm()), r.named.encryptionKeySignature)
}

// encryptionKeyFingerprint is the account key fingerprint of encryptionKey,
// over the PEM the statement is about. For the own key that is the one form
// Keeper writes a public key in.
func (r accountRecipient) encryptionKeyFingerprint() (string, error) {
	key, err := r.encryptionKey()
	if err != nil {
		return "", err
	}
	publicPEM := r.named.encryptionPublicKey
	if r.own != nil {
		if publicPEM, err = crypto.PublicKeyToPEM(key); err != nil {
			return "", err
		}
	}
	return crypto.AccountKeyFingerprint([]byte(publicPEM)), nil
}

// commitmentFingerprint identifies the key a wrap for this recipient goes to,
// for the recipient commitment of a rewrap decision.
func (r accountRecipient) commitmentFingerprint() (string, error) {
	key, err := r.encryptionKey()
	if err != nil {
		return "", err
	}
	return key.SPKIFingerprint()
}

// errNotOwnAccountKey: a wrap named no account and its key is not this
// Keeper's.
var errNotOwnAccountKey = errors.New("a wrap that names no account must target this Keeper's own account key")

// resolveAccountRecipient decides whether the recipient is this Keeper's own
// account. It is when its signing key is this Keeper's: the active one, for a
// recipient that names no account or ownerAccountID, or the one staged by an
// account key rotation, which the rotation rewraps every grant to before the
// server accepts it, for a recipient that names none. Any other key under the
// owner account, the staged one included, stays a peer key the server chose.
// Keys are compared parsed, so PEM line wrapping cannot make the same key look
// foreign or a foreign key look like ours.
func resolveAccountRecipient(d Deps, ownerAccountID string, named namedRecipient) (accountRecipient, error) {
	signingKey, err := crypto.AccountSigningKey.ParsePublic(named.publicKey)
	if err != nil {
		return accountRecipient{}, &recipientKeyError{err}
	}
	recipient := accountRecipient{named: named}
	if named.accountID != "" && named.accountID != ownerAccountID {
		return recipient, nil
	}
	active, err := keychain.GetActivePublicKeys(d.Store)
	if err != nil {
		return accountRecipient{}, err
	}
	if active.Signing.Equal(signingKey) {
		recipient.own = active.Encryption
		return recipient, nil
	}
	if named.accountID != "" {
		return recipient, nil
	}
	pending, err := keychain.GetPendingPublicKeys(d.Store)
	if err != nil && !errors.Is(err, keychain.ErrSecretNotFound) {
		return accountRecipient{}, err
	}
	if err == nil && pending.Signing.Equal(signingKey) {
		recipient.own = pending.Encryption
		return recipient, nil
	}
	return accountRecipient{}, errNotOwnAccountKey
}

// recipientKeyError: the recipient's signing key does not parse as one.
type recipientKeyError struct{ err error }

func (e *recipientKeyError) Error() string { return e.err.Error() }
func (e *recipientKeyError) Unwrap() error { return e.err }

// recipientFailure answers a failed resolveAccountRecipient. what names the
// key in the parse error, field the request field in the refusal.
func recipientFailure(d Deps, err error, what, field string) proto.BaseResponse {
	var unreadable *recipientKeyError
	switch {
	case errors.As(err, &unreadable):
		d.Logger.Printf("group dek wrap target error: failed to parse %s: %v", what, err)
		return errs.CodeResponse(errs.ErrCodeValidation, "failed to parse "+what+": "+err.Error())
	case errors.Is(err, errNotOwnAccountKey):
		d.Logger.Println("group dek wrap refused: no account named and the target is not this Keeper's key")
		return errs.CodeResponse(errs.ErrCodeValidation, field+": "+err.Error())
	}
	d.Logger.Printf("group dek wrap target error: failed to read own key: %v", err)
	return errs.Response(err)
}

// encryptionKeyNotVouched refuses a wrap to an encryption key the peer's
// signing key does not vouch for, in the class of a pin failure.
func encryptionKeyNotVouched(d Deps) proto.BaseResponse {
	d.Logger.Println("group dek wrap refused: the recipient's signing key does not vouch for its encryption key")
	return errs.CodeResponse(errs.ErrCodePeerKeyChanged, proto.ErrEncryptionKeyNotVouched.Error())
}

// commitmentFailure answers a rewrap request whose recipients could not be
// committed to. fallback is the caller's answer to a malformed request.
func commitmentFailure(d Deps, err error, fallback proto.BaseResponse) proto.BaseResponse {
	if errors.Is(err, proto.ErrEncryptionKeyNotVouched) {
		return encryptionKeyNotVouched(d)
	}
	return activeKeyFailure(err, fallback)
}

// archiveRegrantPinAccount is the account an archive re-grant recipient is
// pinned under. The coordinator re-granting to itself names its own account;
// when that recipient's key is also this Keeper's active key there is no peer
// to pin or prove, so it is judged as self (no account).
func archiveRegrantPinAccount(recipient accountRecipient) string {
	if recipient.own != nil {
		return ""
	}
	return recipient.named.accountID
}
