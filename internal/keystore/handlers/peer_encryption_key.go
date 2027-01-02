// peer_encryption_key.go — whether a peer's encryption key is the one this
// Keeper accepted before.
//
// The pin holds the signing key. The statement shows that this signing key
// vouches for the encryption key, and it would show the same for a second one:
// whoever can sign as the account could then move every wrap to a key of their
// own, with nothing for a peer to notice. No honest account does that, because
// signup, rotation and recovery each make both keys together.
//
// Contract: docs/protocol.md "An account's two keys" and "Peer account key
// pins (account key trust v1)".

package handlers

import (
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

const secondEncryptionKeyMessage = "the account's signing key vouches for another encryption key than the one accepted before"

// settlePeerEncryptionKey judges the encryption key whose fingerprint is given
// and records it on pin, the record an allowed observation is about to
// persist. The caller has verified the signing key's statement for it. On a
// refusal the caller writes no pin.
//
// This Keeper's own account is skipped: its encryption key comes from the
// keychain, not from a server.
func settlePeerEncryptionKey(
	d Deps, recipient accountRecipient, fingerprint string, pin *keychain.PeerKeyPin,
) (proto.BaseResponse, bool) {
	if recipient.own != nil {
		return proto.BaseResponse{Success: true}, true
	}
	if accepted, ok := pin.AcceptedEncryptionKey(); ok && accepted != fingerprint {
		d.Logger.Println("peer encryption key refused: the pinned signing key vouched for another one before")
		return errs.CodeResponse(errs.ErrCodePeerKeyChanged, secondEncryptionKeyMessage), false
	}
	// A new record, never a write through the pointer: pin is a shallow copy
	// of the stored one.
	pin.EncryptionKey = &keychain.PeerEncryptionKey{SigningFingerprint: pin.Fingerprint, Fingerprint: fingerprint}
	return proto.BaseResponse{Success: true}, true
}
