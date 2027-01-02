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
// With a trust file the log has to prove that statement too, whatever proved
// the signing key: an MLS leaf proves only that one. A proof recorded for
// exactly this pair of keys is enough, also while the trust file is unusable,
// as it is for the signing key (requirePeerKeyProof).
//
// This Keeper's own account is skipped: its encryption key comes from the
// keychain, not from a server.
func settlePeerEncryptionKey(
	d Deps, owner string, recipient accountRecipient, fingerprint string,
	pin *keychain.PeerKeyPin, evidence *proto.KeyTransparencyEvidence,
) (proto.BaseResponse, bool) {
	settled := proto.BaseResponse{Success: true}
	if recipient.own != nil {
		return settled, true
	}
	if accepted, ok := pin.AcceptedEncryptionKey(); ok && accepted != fingerprint {
		d.Logger.Println("peer encryption key refused: the pinned signing key vouched for another one before")
		return errs.CodeResponse(errs.ErrCodePeerKeyChanged, secondEncryptionKeyMessage), false
	}
	// A new record, never a write through the pointer: pin is a shallow copy
	// of the stored one.
	pin.EncryptionKey = &keychain.PeerEncryptionKey{SigningFingerprint: pin.Fingerprint, Fingerprint: fingerprint}
	account := recipient.named.accountID
	if pin.EncryptionKeyTransparencyVerified(owner, account) {
		return settled, true
	}
	pin.EncryptionKeyTransparency = nil
	if !d.KeyTransparency.Required() {
		return settled, true
	}
	if err := verifyEncryptionKeyTransparency(d, recipient, pin.Fingerprint, fingerprint, evidence); err != nil {
		return keyTransparencyRefusal(d, err), false
	}
	pin.EncryptionKeyTransparency = &keychain.PeerEncryptionKeyTransparency{
		OwnerAccountID: owner, AccountID: account,
		SigningFingerprint: pin.Fingerprint, Fingerprint: fingerprint, VerifiedAt: d.Now().Unix(),
	}
	return settled, true
}
