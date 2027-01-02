// peer_key_pin.go — the four pin management payloads (account key trust v1).
//
// None of these types carries key material in either direction. What crosses
// the bridge is a fingerprint (a hash of a public key), a state word, and three
// timestamps. `peer_key_pin_verify` is the one exception in shape only: it
// takes the public key PEM the server is currently serving so the Keeper can
// recompute the fingerprint itself rather than take the caller's word for it,
// and a public key is public material.
//
// Contract: docs/protocol.md "Peer account key pins (account key trust v1)".

package proto

// PeerKeyPinInfo is one pin as the Extension sees it. Deliberately not the
// stored record: `last_rotation_fingerprint` stays inside the Keeper, because
// the SPA has no use for the previous key's fingerprint and showing it would
// invite comparing the wrong pair.
type PeerKeyPinInfo struct {
	AccountID   string `json:"account_id"`
	Fingerprint string `json:"fingerprint"`
	State       string `json:"state"`
	FirstSeenAt int64  `json:"first_seen_at"`
	LastSeenAt  int64  `json:"last_seen_at"`
	VerifiedAt  int64  `json:"verified_at,omitempty"`
	// KeyTransparencyVerified reports whether a Key Transparency log proof
	// verified this pin's current key for this owner. It is independent of
	// State: with a trust file configured, the wrap actions ask for an
	// enrollment proof whenever it is false.
	KeyTransparencyVerified bool `json:"key_transparency_verified"`
	// EncryptionKeyTransparencyVerified reports the same for the encryption
	// key the pin accepts under that key. While it is false, a wrap under a
	// trust file asks for encryption_key_evidence.
	EncryptionKeyTransparencyVerified bool `json:"encryption_key_transparency_verified"`
}

// PeerKeyPinListRequest asks for every pin this owner holds on this device.
type PeerKeyPinListRequest struct {
	OwnerAccountID string `json:"owner_account_id"`
}

func (r PeerKeyPinListRequest) Validate() error {
	return requireMessageUUID(r.OwnerAccountID, "owner_account_id")
}

// PeerKeyPinListResponseData carries the pins in index order. An owner with no
// pins gets an empty list, not an error.
type PeerKeyPinListResponseData struct {
	Pins []PeerKeyPinInfo `json:"pins"`
}

// PeerKeyPinGetRequest reads one pin.
type PeerKeyPinGetRequest struct {
	OwnerAccountID string `json:"owner_account_id"`
	AccountID      string `json:"account_id"`
}

func (r PeerKeyPinGetRequest) Validate() error {
	if err := requireMessageUUID(r.OwnerAccountID, "owner_account_id"); err != nil {
		return err
	}
	return requireMessageUUID(r.AccountID, "account_id")
}

// PeerKeyPinGetResponseData reports absence as data rather than as not_found:
// "this peer has never been observed" is the ordinary first-run answer, and the
// caller branches on it to decide whether to fetch a rotation chain at all.
type PeerKeyPinGetResponseData struct {
	Found bool            `json:"found"`
	Pin   *PeerKeyPinInfo `json:"pin,omitempty"`
}

// PeerKeyPinVerifyRequest confirms a fingerprint a human compared out of band.
//
// Both the fingerprint and the key are required, and the Keeper checks that
// they agree. That check is the point of the action: if the user read out
// fingerprint A over the phone while the server is now serving key B, promoting
// B to `verified` would launder exactly the substitution the pin exists to
// catch.
//
// SafetyNumberB64 (0.0.55, design Q10) is the pairwise safety number the
// human compared or scanned, when that is how they compared. The Keeper then
// also recomputes it from its own key and public_key and refuses a mismatch.
type PeerKeyPinVerifyRequest struct {
	OwnerAccountID  string `json:"owner_account_id"`
	AccountID       string `json:"account_id"`
	Fingerprint     string `json:"fingerprint"`
	PublicKey       string `json:"public_key"`
	SafetyNumberB64 string `json:"safety_number_b64,omitempty"`
}

func (r PeerKeyPinVerifyRequest) Validate() error {
	if err := requireMessageUUID(r.OwnerAccountID, "owner_account_id"); err != nil {
		return err
	}
	if err := requireMessageUUID(r.AccountID, "account_id"); err != nil {
		return err
	}
	if err := requireKeyFingerprint(r.Fingerprint, "fingerprint"); err != nil {
		return err
	}
	if r.SafetyNumberB64 != "" {
		raw, err := requireBase64(r.SafetyNumberB64, "safety_number_b64")
		if err != nil {
			return err
		}
		if len(raw) != SafetyNumberBytes {
			return newValidationError("safety_number_b64", "must be 32 bytes")
		}
	}
	return requirePEM(r.PublicKey, "public_key")
}

// PeerKeyPinVerifyResponseData echoes the settled state. `state` is always
// `verified` — the action has one outcome, and anything else is an error.
type PeerKeyPinVerifyResponseData struct {
	State       string `json:"state"`
	Fingerprint string `json:"fingerprint"`
}

// PeerKeyPinForgetRequest discards a pin deliberately. This is the only way a
// pin goes away: account reset and logout leave pins alone, so a human's
// verification survives signing back in on the same device.
type PeerKeyPinForgetRequest struct {
	OwnerAccountID string `json:"owner_account_id"`
	AccountID      string `json:"account_id"`
}

func (r PeerKeyPinForgetRequest) Validate() error {
	if err := requireMessageUUID(r.OwnerAccountID, "owner_account_id"); err != nil {
		return err
	}
	return requireMessageUUID(r.AccountID, "account_id")
}

// PeerKeyPinForgetResponseData reports whether a pin was actually there.
// Idempotent: forgetting nothing succeeds with `forgotten:false`.
type PeerKeyPinForgetResponseData struct {
	Forgotten bool `json:"forgotten"`
}

// PeerKeyChangedResponseData rides on a `peer_key_changed` failure, which is
// the one refusal that carries data.
//
// The SPA has to put the two fingerprints side by side and ask a human which
// one is right. Without them it would have to go back to the Keeper for the
// pin and back to the server for the key it was just handed, to redraw a
// banner about the refusal it already has. Both values are hashes of public
// keys, so nothing here is material the failure did not already imply.
//
// Deliberately named *ResponseData so the no-raw-secret scan covers it like
// every other response shape.
type PeerKeyChangedResponseData struct {
	// ObservedFingerprint is the key the server is serving right now.
	ObservedFingerprint string `json:"observed_fingerprint"`
	// PinnedFingerprint is the key this owner had already accepted. It is
	// unchanged by the refusal and stays the pinned value until a human
	// settles the difference.
	PinnedFingerprint string `json:"pinned_fingerprint"`
}

// SafetyNumberBytes is the length of the pairwise safety number's value, a
// SHA-256 digest, and SafetyNumberDigits the length of its decimal rendering
// (12 groups of 5).
const (
	SafetyNumberBytes  = 32
	SafetyNumberDigits = 60
)

// PeerKeySafetyNumberRequest names the pair: this owner and one peer, with the
// peer's public key as the directory serves it.
type PeerKeySafetyNumberRequest struct {
	OwnerAccountID string `json:"owner_account_id"`
	AccountID      string `json:"account_id"`
	PublicKey      string `json:"public_key"`
}

func (r PeerKeySafetyNumberRequest) Validate() error {
	if err := requireMessageUUID(r.OwnerAccountID, "owner_account_id"); err != nil {
		return err
	}
	if err := requireMessageUUID(r.AccountID, "account_id"); err != nil {
		return err
	}
	if r.OwnerAccountID == r.AccountID {
		return newValidationError("account_id", "must be another account than the owner")
	}
	return requirePEM(r.PublicKey, "public_key")
}

// PeerKeySafetyNumberResponseData is the number both sides compare, as digits
// and as the bytes a QR code carries, and the two fingerprints it covers.
type PeerKeySafetyNumberResponseData struct {
	SafetyNumber    string `json:"safety_number"`
	SafetyNumberB64 string `json:"safety_number_b64"`
	OwnFingerprint  string `json:"own_fingerprint"`
	PeerFingerprint string `json:"peer_fingerprint"`
}
