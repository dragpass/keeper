// succession.go — when one account's leaf may take another leaf's place in a
// group (design §0.3 policy 1, Q1, Q2).
//
// # The rule
//
// A Commit that removes a leaf of account A and adds a leaf of A under another
// signature key hands A's seat to a different device. That is a succession,
// and it is allowed in exactly two ways:
//
//	H   the old leaf approved it: a handover statement naming the removed
//	    leaf (device and key) and the added leaf (device and key), signed with
//	    the removed leaf's own signature key, rides in the Commit's
//	    authenticated data. The removed leaf is the one in the tree the Commit
//	    was applied to, so the key it is checked against is the authenticated
//	    group's, never one a server hands out.
//	Rv  account recovery (Q2): the added leaf's account key is not the
//	    removed leaf's (RK24 recovery registers a new account key, and a key
//	    change only verifies at all over a rotation chain the leaf verifier
//	    accepted), and the committer is another account. In a room with
//	    roles the committer must also be its owner or an admin under the
//	    roles before the Commit; in a DM the other account is the peer. A
//	    group without roles seats nobody.
//	    Building one also needs a person on this device to ask for it
//	    (UserInitiated): a recovered identity is seated only by a peer's
//	    decision, never by automation. It is a new identity taking a seat,
//	    not the old one's succession: the pin moves to rotated, not verified.
//
// A server login token alone never satisfies either: it neither holds the old
// leaf's key nor changes the account key. A device that has the account key
// (from a password) but not the old device still needs the old device's
// approval.
//
// A leaf of A re-added under the same signature key it had is a re-seat (a
// rejoin), not a succession, and is not judged here.
//
// # Time
//
// A handover is valid for at most HandoverMaxSeconds (7 days) between
// issued_at and expires_at; the old device signs expires_at = issued_at + 7
// days and refuses to sign one for a request that has expired. Construction checks the current time. Application checks the
// verified admission time for the exact Commit, so an offline member may
// apply timely admitted history without permitting a fresh late replacement.

package chatstate

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

const (
	// LeafHandoverDomain keeps a handover signature from verifying as any
	// other statement the same leaf key could be made to sign. MLS's own
	// signatures carry the "MLS 1.0 " label prefix, so none of them starts
	// with this.
	LeafHandoverDomain  = "dragpass.mls.leaf.handover"
	LeafHandoverVersion = 1

	// HandoverMaxSeconds is the longest a handover is valid after its
	// issued_at: 7 days (lv97, user decision 2026-12-07). The takeover
	// request keeps its ten-minute window, which bounds when the old device
	// signs; the handover itself lets a peer that comes online late still
	// complete a replacement the server admitted in time.
	HandoverMaxSeconds = 7 * 24 * 60 * 60
)

// LeafHandover is the old leaf's approval of one succession.
type LeafHandover struct {
	AccountID      string
	OldDeviceID    string
	OldFingerprint string
	NewDeviceID    string
	NewFingerprint string
	IssuedAt       int64
	ExpiresAt      int64
	Signature      []byte
}

// LeafHandoverCanonical renders the signing string.
//
//	dragpass.mls.leaf.handover|1|<account_id>|<old_device_id>|<old_fp>|<new_device_id>|<new_fp>|<issued_at>|<expires_at>
func LeafHandoverCanonical(h LeafHandover) string {
	return strings.Join([]string{
		LeafHandoverDomain,
		strconv.Itoa(LeafHandoverVersion),
		h.AccountID,
		h.OldDeviceID,
		h.OldFingerprint,
		h.NewDeviceID,
		h.NewFingerprint,
		strconv.FormatInt(h.IssuedAt, 10),
		strconv.FormatInt(h.ExpiresAt, 10),
	}, "|")
}

var (
	lowerUUID  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	lowerHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ErrHandoverInvalid — a handover is malformed, names another succession than
// the one it is offered for, or its signature does not verify under the old
// leaf's key.
var ErrHandoverInvalid = errors.New("chat state leaf handover is not valid for this succession")

// Validate checks the statement's shape and window, not its signature.
func (h LeafHandover) Validate() error {
	for _, id := range []string{h.AccountID, h.OldDeviceID, h.NewDeviceID} {
		if !lowerUUID.MatchString(id) || id == "00000000-0000-0000-0000-000000000000" {
			return ErrHandoverInvalid
		}
	}
	if !lowerHex64.MatchString(h.OldFingerprint) || !lowerHex64.MatchString(h.NewFingerprint) {
		return ErrHandoverInvalid
	}
	if h.OldDeviceID == h.NewDeviceID || h.OldFingerprint == h.NewFingerprint {
		return ErrHandoverInvalid
	}
	if h.IssuedAt <= 0 || h.ExpiresAt <= h.IssuedAt || h.ExpiresAt-h.IssuedAt > HandoverMaxSeconds {
		return ErrHandoverInvalid
	}
	if !crypto.MLSLeafKey.ValidSignature(h.Signature) {
		return ErrHandoverInvalid
	}
	return nil
}

// VerifyUnder checks the signature under the old leaf's raw Ed25519 key and
// that the key is the one the statement names.
func (h LeafHandover) VerifyUnder(oldKey []byte) error {
	if err := h.Validate(); err != nil {
		return err
	}
	if !crypto.MLSLeafKey.ValidPublicKey(oldKey) || leafKeyFingerprint(oldKey) != h.OldFingerprint {
		return ErrHandoverInvalid
	}
	if crypto.MLSLeafKey.Verify(oldKey, []byte(LeafHandoverCanonical(h)), h.Signature) != nil {
		return ErrHandoverInvalid
	}
	return nil
}

// Same reports whether two handovers are the same signed statement.
func (h LeafHandover) Same(o LeafHandover) bool {
	return LeafHandoverCanonical(h) == LeafHandoverCanonical(o) && bytes.Equal(h.Signature, o.Signature)
}

func leafKeyFingerprint(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:])
}

// ─── the authenticated data a replace Commit carries ────────────────────────
//
// The handovers ride in the Commit's one evidence document
// (proto.MLSCommitEvidence), next to the signed statements a Remove rests on.
// This file only converts between that wire shape and LeafHandover; the
// document is written and read by proto alone, so the statement rule and this
// one never read the same bytes differently.

// LeafHandoverFromWire reads a handover as it crosses the wire.
func LeafHandoverFromWire(w proto.MLSLeafHandover) (LeafHandover, error) {
	sig, err := base64.StdEncoding.DecodeString(w.Signature)
	if err != nil {
		return LeafHandover{}, ErrHandoverInvalid
	}
	h := LeafHandover{
		AccountID: w.AccountID, OldDeviceID: w.OldDeviceID, OldFingerprint: w.OldSignatureKeyFP,
		NewDeviceID: w.NewDeviceID, NewFingerprint: w.NewSignatureKeyFP,
		IssuedAt: w.IssuedAt, ExpiresAt: w.ExpiresAt, Signature: sig,
	}
	if err := h.Validate(); err != nil {
		return LeafHandover{}, err
	}
	return h, nil
}

// Wire is the handover's wire shape.
func (h LeafHandover) Wire() proto.MLSLeafHandover {
	return proto.MLSLeafHandover{
		AccountID: h.AccountID, OldDeviceID: h.OldDeviceID, OldSignatureKeyFP: h.OldFingerprint,
		NewDeviceID: h.NewDeviceID, NewSignatureKeyFP: h.NewFingerprint,
		IssuedAt: h.IssuedAt, ExpiresAt: h.ExpiresAt,
		Signature: base64.StdEncoding.EncodeToString(h.Signature),
	}
}

// DecodeHandovers reads the handovers of a received Commit's authenticated
// data. Empty data, or a document with statements and no handover, is none.
// Data that is not exactly an evidence document is an error: a Commit
// carrying data this device cannot read is refused rather than read as
// carrying nothing.
func DecodeHandovers(data []byte) ([]LeafHandover, error) {
	ev, err := proto.DecodeMLSCommitEvidence(data)
	if err != nil {
		return nil, ErrHandoverInvalid
	}
	if len(ev.Handovers) == 0 {
		return nil, nil
	}
	out := make([]LeafHandover, len(ev.Handovers))
	for i, w := range ev.Handovers {
		if out[i], err = LeafHandoverFromWire(w); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ─── the judgement ──────────────────────────────────────────────────────────

// SuccessionLeaf is one leaf as the rule needs it. AccountKey is the
// fingerprint of the account key its declaration carries; empty when the
// declaration could not be read, which never counts as a changed key.
type SuccessionLeaf struct {
	AccountID    string
	DeviceID     string
	SignatureKey []byte
	AccountKey   string
}

// Fingerprint is the leaf signature key's fingerprint.
func (l SuccessionLeaf) Fingerprint() string { return leafKeyFingerprint(l.SignatureKey) }

// SuccessionChange is one Commit, built here or received: who commits it,
// which leaves of the tree before it it removes, what it adds, and the
// handovers it carries.
type SuccessionChange struct {
	// HandoverTime is the local build time, or independently verified server
	// admission time for received history. Zero never authorizes a handover.
	HandoverTime       int64
	CommitterAccountID string
	Removed            []SuccessionLeaf
	Added              []SuccessionLeaf
	Handovers          []LeafHandover

	// Building is set for a Commit this device builds, and UserInitiated when
	// a person on this device asked for it. Receiving leaves both false; the
	// app's word is no evidence on another device.
	Building      bool
	UserInitiated bool

	// Roles are the group's roles the Commit is judged against (nil for a
	// group without roles, which seats nobody). In a room only its owner or an
	// admin seats a recovered identity.
	Roles *Roles
}

// JudgeSuccession holds a Commit to the rule above. Nil means allowed.
func JudgeSuccession(c SuccessionChange) error {
	refuse := func(reason string) error {
		return &UnauthorizedCommitError{CommitterAccountID: c.CommitterAccountID, Reason: reason}
	}
	for _, added := range c.Added {
		var removedOfAccount []SuccessionLeaf
		for _, r := range c.Removed {
			if r.AccountID == added.AccountID {
				removedOfAccount = append(removedOfAccount, r)
			}
		}
		if len(removedOfAccount) == 0 {
			continue // a plain Add, judged by the authority rules
		}
		if slices.ContainsFunc(removedOfAccount, func(r SuccessionLeaf) bool {
			return bytes.Equal(r.SignatureKey, added.SignatureKey)
		}) {
			continue // a re-seat of the same leaf key
		}
		if approvedByOldLeaf(c.Handovers, removedOfAccount, added, c.HandoverTime) {
			continue // H
		}
		if recoveredIdentity(removedOfAccount, added) && c.CommitterAccountID != added.AccountID &&
			(!c.Building || c.UserInitiated) && maySeatRecovered(c.Roles, c.CommitterAccountID) {
			continue // Rv
		}
		return refuse("a leaf of an account replaces another of its leaves without the old leaf's handover or a person seating a recovered identity")
	}
	return nil
}

// maySeatRecovered is Rv's committer rule: a room owner or admin, or a DM
// peer.
func maySeatRecovered(roles *Roles, committer string) bool {
	if roles == nil {
		return false
	}
	return roles.Kind != RolesKindRoom || roles.RoleOf(committer) != ""
}

func approvedByOldLeaf(handovers []LeafHandover, removed []SuccessionLeaf, added SuccessionLeaf, at int64) bool {
	for _, h := range handovers {
		if !h.ValidAt(at) {
			continue
		}
		if h.AccountID != added.AccountID || h.NewDeviceID != added.DeviceID || h.NewFingerprint != added.Fingerprint() {
			continue
		}
		for _, r := range removed {
			if h.OldDeviceID == r.DeviceID && h.VerifyUnder(r.SignatureKey) == nil {
				return true
			}
		}
	}
	return false
}

// recoveredIdentity reports whether the entering leaf carries another account
// key than every leaf of the account it replaces. An unreadable key on either
// side is never a change.
func recoveredIdentity(removed []SuccessionLeaf, added SuccessionLeaf) bool {
	if added.AccountKey == "" {
		return false
	}
	for _, r := range removed {
		if r.AccountKey == "" || r.AccountKey == added.AccountKey {
			return false
		}
	}
	return true
}

// ValidAt applies the exclusive deadline to a trusted admission or build time.
func (h LeafHandover) ValidAt(at int64) bool {
	return at > 0 && h.IssuedAt <= at && at < h.ExpiresAt
}
