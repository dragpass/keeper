package chatstate

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/proto"
)

const (
	succAccount = "b2222222-2222-4222-8222-222222222222"
	succOther   = "a1111111-1111-4111-8111-111111111111"
	succOldDev  = "d1111111-1111-4111-8111-111111111111"
	succNewDev  = "d2222222-2222-4222-8222-222222222222"
)

func leafKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// signed is old approving new, both keys given.
func signed(oldPub ed25519.PublicKey, oldPriv ed25519.PrivateKey, newPub ed25519.PublicKey) LeafHandover {
	h := LeafHandover{
		AccountID: succAccount, OldDeviceID: succOldDev, OldFingerprint: leafKeyFingerprint(oldPub),
		NewDeviceID: succNewDev, NewFingerprint: leafKeyFingerprint(newPub),
		IssuedAt: 1758240000, ExpiresAt: 1758240600,
	}
	h.Signature = ed25519.Sign(oldPriv, []byte(LeafHandoverCanonical(h)))
	return h
}

func TestLeafHandoverCanonical_IsTheContractBytes(t *testing.T) {
	h := LeafHandover{
		AccountID: succAccount, OldDeviceID: succOldDev, OldFingerprint: strings.Repeat("a", 64),
		NewDeviceID: succNewDev, NewFingerprint: strings.Repeat("b", 64), IssuedAt: 1758240000, ExpiresAt: 1758240600,
	}
	want := "dragpass.mls.leaf.handover|1|" + succAccount + "|" + succOldDev + "|" + strings.Repeat("a", 64) +
		"|" + succNewDev + "|" + strings.Repeat("b", 64) + "|1758240000|1758240600"
	if got := LeafHandoverCanonical(h); got != want {
		t.Fatalf("canonical = %q\nwant       %q", got, want)
	}
}

func TestLeafHandover_ValidateHoldsTheWindowAndTheShape(t *testing.T) {
	oldPub, oldPriv := leafKey(t)
	newPub, _ := leafKey(t)
	good := signed(oldPub, oldPriv, newPub)
	if err := good.VerifyUnder(oldPub); err != nil {
		t.Fatalf("a good handover = %v", err)
	}
	for name, mutate := range map[string]func(*LeafHandover){
		"window longer than 7 days": func(h *LeafHandover) { h.ExpiresAt = h.IssuedAt + HandoverMaxSeconds + 1 },
		"expires before issued":     func(h *LeafHandover) { h.ExpiresAt = h.IssuedAt - 1 },
		"same device":               func(h *LeafHandover) { h.NewDeviceID = h.OldDeviceID },
		"same key":                  func(h *LeafHandover) { h.NewFingerprint = h.OldFingerprint },
		"upper-case fingerprint":    func(h *LeafHandover) { h.NewFingerprint = strings.ToUpper(h.NewFingerprint) },
		"short signature":           func(h *LeafHandover) { h.Signature = h.Signature[:10] },
		"nil account":               func(h *LeafHandover) { h.AccountID = "00000000-0000-0000-0000-000000000000" },
	} {
		h := good
		mutate(&h)
		if err := h.VerifyUnder(oldPub); !errors.Is(err, ErrHandoverInvalid) {
			t.Errorf("%s: %v; want ErrHandoverInvalid", name, err)
		}
	}
	// A zero-length window is refused by the shape check itself, not only
	// by the signature over a changed field.
	empty := good
	empty.ExpiresAt = empty.IssuedAt
	if err := empty.Validate(); !errors.Is(err, ErrHandoverInvalid) {
		t.Errorf("a zero-length handover passed Validate: %v", err)
	}
	// Any change to a signed field breaks the signature.
	moved := good
	moved.IssuedAt++
	if err := moved.VerifyUnder(oldPub); !errors.Is(err, ErrHandoverInvalid) {
		t.Errorf("a re-dated handover verified: %v", err)
	}
	other, _ := leafKey(t)
	if err := good.VerifyUnder(other); !errors.Is(err, ErrHandoverInvalid) {
		t.Errorf("a handover verified under another key: %v", err)
	}
}

func TestHandovers_RoundTripAndRefuseAnythingElse(t *testing.T) {
	oldPub, oldPriv := leafKey(t)
	newPub, _ := leafKey(t)
	h := signed(oldPub, oldPriv, newPub)
	ad, err := proto.MLSCommitEvidence{Handovers: []proto.MLSLeafHandover{h.Wire()}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeHandovers(ad)
	if err != nil || len(back) != 1 || !back[0].Same(h) {
		t.Fatalf("round trip = %+v, %v", back, err)
	}
	if none, err := DecodeHandovers(nil); none != nil || err != nil {
		t.Fatalf("no data decodes as %v, %v", none, err)
	}
	statementsOnly := `{"v":1,"leaves":[{"conversation_id":"c","account_id":"a","requested_at":1,"signature":"s"}]}`
	if none, err := DecodeHandovers([]byte(statementsOnly)); none != nil || err != nil {
		t.Fatalf("a document of statements alone decodes as %v, %v; want no handover", none, err)
	}
	for name, data := range map[string]string{
		"unknown field":     strings.Replace(string(ad), `"v":1`, `"v":1,"x":0`, 1),
		"trailing value":    string(ad) + `{}`,
		"other version":     strings.Replace(string(ad), `"v":1`, `"v":2`, 1),
		"empty document":    `{"v":1,"handovers":[]}`,
		"not json":          "handover",
		"bad signature b64": strings.Replace(string(ad), `"signature":"`, `"signature":"!`, 1),
		"too large":         strings.Repeat(" ", proto.MLSCommitEvidenceMaxBytes+1),
	} {
		if _, err := DecodeHandovers([]byte(data)); !errors.Is(err, ErrHandoverInvalid) {
			t.Errorf("%s: %v; want ErrHandoverInvalid", name, err)
		}
	}
}

func succLeaf(account, device string, key ed25519.PublicKey, accountKey string) SuccessionLeaf {
	return SuccessionLeaf{AccountID: account, DeviceID: device, SignatureKey: key, AccountKey: accountKey}
}

func TestJudgeSuccession_OnlyTheOldLeafsApprovalHandsOverTheSeat(t *testing.T) {
	oldPub, oldPriv := leafKey(t)
	newPub, newPriv := leafKey(t)
	old := succLeaf(succAccount, succOldDev, oldPub, "k1")
	next := succLeaf(succAccount, succNewDev, newPub, "k1")
	base := SuccessionChange{CommitterAccountID: succOther, Removed: []SuccessionLeaf{old}, Added: []SuccessionLeaf{next}}

	refused := func(name string, c SuccessionChange) {
		t.Helper()
		var u *UnauthorizedCommitError
		if err := JudgeSuccession(c); !errors.As(err, &u) || u.CommitterAccountID != c.CommitterAccountID {
			t.Errorf("%s: %v; want an unauthorized commit naming the committer", name, err)
		}
	}
	refused("no handover", base)
	with := base
	with.Handovers = []LeafHandover{signed(oldPub, oldPriv, newPub)}
	with.HandoverTime = with.Handovers[0].IssuedAt
	if err := JudgeSuccession(with); err != nil {
		t.Fatalf("an approved succession = %v", err)
	}
	selfSigned := base
	selfSigned.Handovers = []LeafHandover{signed(oldPub, newPriv, newPub)}
	refused("the new leaf approving itself", selfSigned)

	otherNew, _ := leafKey(t)
	elsewhere := base
	elsewhere.Handovers = []LeafHandover{signed(oldPub, oldPriv, otherNew)}
	refused("an approval of another new leaf", elsewhere)

	wrongDevice := with
	h := signed(oldPub, oldPriv, newPub)
	h.OldDeviceID = "d3333333-3333-4333-8333-333333333333"
	h.Signature = ed25519.Sign(oldPriv, []byte(LeafHandoverCanonical(h)))
	wrongDevice.Handovers = []LeafHandover{h}
	refused("an approval naming another old device", wrongDevice)

	// A re-seat under the same key and a plain Add are not successions.
	reseat := SuccessionChange{CommitterAccountID: succOther, Removed: []SuccessionLeaf{old},
		Added: []SuccessionLeaf{succLeaf(succAccount, succOldDev, oldPub, "k1")}}
	if err := JudgeSuccession(reseat); err != nil {
		t.Errorf("a re-seat = %v", err)
	}
	add := SuccessionChange{CommitterAccountID: succOther, Added: []SuccessionLeaf{next}}
	if err := JudgeSuccession(add); err != nil {
		t.Errorf("a plain add = %v", err)
	}
}

func TestJudgeSuccession_ARecoveredIdentityIsSeatedOnlyByAPerson(t *testing.T) {
	oldPub, _ := leafKey(t)
	newPub, _ := leafKey(t)
	old := succLeaf(succAccount, succOldDev, oldPub, "k1")
	recovered := succLeaf(succAccount, succNewDev, newPub, "k2")
	c := SuccessionChange{CommitterAccountID: succOther, Roles: &Roles{Kind: RolesKindDM},
		Removed: []SuccessionLeaf{old}, Added: []SuccessionLeaf{recovered}}

	// Received: the account key changed and another member committed it.
	if err := JudgeSuccession(c); err != nil {
		t.Fatalf("a received seat of a recovered identity = %v", err)
	}
	built := c
	built.Building = true
	if err := JudgeSuccession(built); !errors.Is(err, ErrCommitUnauthorized) {
		t.Fatalf("automation seating a recovered identity = %v", err)
	}
	built.UserInitiated = true
	if err := JudgeSuccession(built); err != nil {
		t.Fatalf("a person seating a recovered identity = %v", err)
	}
	// The same account key is no recovery, whoever asks.
	sameKey := built
	sameKey.Added = []SuccessionLeaf{succLeaf(succAccount, succNewDev, newPub, "k1")}
	if err := JudgeSuccession(sameKey); !errors.Is(err, ErrCommitUnauthorized) {
		t.Fatalf("a person seating a same-key device = %v", err)
	}
	// An unreadable key on either side is never a change.
	unread := built
	unread.Added = []SuccessionLeaf{succLeaf(succAccount, succNewDev, newPub, "")}
	if err := JudgeSuccession(unread); !errors.Is(err, ErrCommitUnauthorized) {
		t.Fatalf("an unreadable account key = %v", err)
	}
	// The account cannot seat itself.
	self := c
	self.CommitterAccountID = succAccount
	if err := JudgeSuccession(self); !errors.Is(err, ErrCommitUnauthorized) {
		t.Fatalf("an account seating its own recovered identity = %v", err)
	}
}

// In a room with roles only its owner or an admin seats a recovered identity,
// on receipt as on build; a plain member's Commit is refused. A DM keeps the
// peer rule, and a group without roles seats nobody.
func TestJudgeSuccession_InARoomOnlyTheOwnerOrAnAdminSeatsARecoveredIdentity(t *testing.T) {
	const owner, admin, member = "e1111111-1111-4111-8111-111111111111", "e2222222-2222-4222-8222-222222222222", succOther
	oldPub, _ := leafKey(t)
	newPub, _ := leafKey(t)
	old := succLeaf(succAccount, succOldDev, oldPub, "k1")
	recovered := succLeaf(succAccount, succNewDev, newPub, "k2")
	room, err := RolesFromEntries(RolesKindRoom, []RoleEntry{{AccountID: owner, Role: RoleOwner}, {AccountID: admin, Role: RoleAdmin}})
	if err != nil {
		t.Fatal(err)
	}
	dm := Roles{Kind: RolesKindDM}
	for _, tc := range []struct {
		name      string
		roles     *Roles
		committer string
		allowed   bool
	}{
		{"room owner", &room, owner, true},
		{"room admin", &room, admin, true},
		{"room member", &room, member, false},
		{"dm peer", &dm, member, true},
		{"no roles", nil, member, false},
		{"no roles, the owner's account", nil, owner, false},
	} {
		for _, building := range []bool{false, true} {
			err := JudgeSuccession(SuccessionChange{
				CommitterAccountID: tc.committer,
				Removed:            []SuccessionLeaf{old}, Added: []SuccessionLeaf{recovered},
				Roles: tc.roles, Building: building, UserInitiated: building,
			})
			if (err == nil) != tc.allowed {
				t.Errorf("%s (building %v) = %v; want allowed %v", tc.name, building, err, tc.allowed)
			}
			if err != nil && !errors.Is(err, ErrCommitUnauthorized) {
				t.Errorf("%s: %v; want ErrCommitUnauthorized", tc.name, err)
			}
		}
	}
}

func TestJudgeSuccessionRejectsHandoverWithoutTimelyAdmission(t *testing.T) {
	oldPub, oldPriv := leafKey(t)
	newPub, _ := leafKey(t)
	h := signed(oldPub, oldPriv, newPub)
	c := SuccessionChange{CommitterAccountID: succOther,
		Removed:   []SuccessionLeaf{succLeaf(succAccount, succOldDev, oldPub, "k1")},
		Added:     []SuccessionLeaf{succLeaf(succAccount, succNewDev, newPub, "k1")},
		Handovers: []LeafHandover{h},
	}
	if err := JudgeSuccession(c); !errors.Is(err, ErrCommitUnauthorized) {
		t.Fatalf("handover without verified admission was accepted: %v", err)
	}
}

func TestJudgeSuccessionAdmissionWindow(t *testing.T) {
	oldPub, oldPriv := leafKey(t)
	newPub, _ := leafKey(t)
	h := signed(oldPub, oldPriv, newPub)
	c := SuccessionChange{CommitterAccountID: succOther,
		Removed: []SuccessionLeaf{succLeaf(succAccount, succOldDev, oldPub, "k1")},
		Added:   []SuccessionLeaf{succLeaf(succAccount, succNewDev, newPub, "k1")}, Handovers: []LeafHandover{h}}
	for _, tc := range []struct {
		at    int64
		allow bool
	}{{0, false}, {h.IssuedAt - 1, false}, {h.IssuedAt, true}, {h.ExpiresAt - 1, true}, {h.ExpiresAt, false}, {h.ExpiresAt + 1, false}} {
		c.HandoverTime = tc.at
		if err := JudgeSuccession(c); (err == nil) != tc.allow {
			t.Fatalf("time %d allowed=%v: %v", tc.at, tc.allow, err)
		}
	}
}

// lv97 (user, 2026-12-07): a handover is valid for up to 7 days after its
// issued_at. A replacement admitted six days after the approval succeeds; one
// admitted at the signed expiry, and a handover signed for longer than 7
// days, are refused.
func TestJudgeSuccessionAcceptsASevenDayHandoverAndNoLonger(t *testing.T) {
	oldPub, oldPriv := leafKey(t)
	newPub, _ := leafKey(t)
	const week = 7 * 24 * 60 * 60
	sign := func(lifetime int64) LeafHandover {
		h := LeafHandover{
			AccountID: succAccount, OldDeviceID: succOldDev, OldFingerprint: leafKeyFingerprint(oldPub),
			NewDeviceID: succNewDev, NewFingerprint: leafKeyFingerprint(newPub),
			IssuedAt: 1758240000, ExpiresAt: 1758240000 + lifetime,
		}
		h.Signature = ed25519.Sign(oldPriv, []byte(LeafHandoverCanonical(h)))
		return h
	}
	change := func(h LeafHandover, at int64) SuccessionChange {
		return SuccessionChange{CommitterAccountID: succOther,
			Removed:   []SuccessionLeaf{succLeaf(succAccount, succOldDev, oldPub, "k1")},
			Added:     []SuccessionLeaf{succLeaf(succAccount, succNewDev, newPub, "k1")},
			Handovers: []LeafHandover{h}, HandoverTime: at}
	}
	week7 := sign(week)
	if err := week7.VerifyUnder(oldPub); err != nil {
		t.Fatalf("a 7-day handover = %v", err)
	}
	if err := JudgeSuccession(change(week7, week7.IssuedAt+6*24*60*60)); err != nil {
		t.Fatalf("admitted six days after the approval: %v", err)
	}
	if err := JudgeSuccession(change(week7, week7.ExpiresAt)); !errors.Is(err, ErrCommitUnauthorized) {
		t.Fatalf("admitted at the signed expiry: %v", err)
	}
	longer := sign(week + 1)
	if err := longer.VerifyUnder(oldPub); !errors.Is(err, ErrHandoverInvalid) {
		t.Fatalf("a handover longer than 7 days verified: %v", err)
	}
	if err := JudgeSuccession(change(longer, longer.IssuedAt+60)); !errors.Is(err, ErrCommitUnauthorized) {
		t.Fatalf("a handover longer than 7 days seated the new leaf: %v", err)
	}
	wire := longer.Wire()
	if err := wire.Validate("handover"); err == nil {
		t.Fatal("the wire decoder accepted a handover longer than 7 days")
	}
	if err := week7.Wire().Validate("handover"); err != nil {
		t.Fatalf("the wire decoder refused a 7-day handover: %v", err)
	}
}
