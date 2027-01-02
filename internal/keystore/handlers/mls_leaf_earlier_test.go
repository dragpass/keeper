// An own leaf whose declaration is of an earlier extension version is a leaf
// this device no longer has: every action answers as on a device without it,
// and a new declaration replaces it without reset_device_identity.

package handlers

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/mls"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// earlierLeafDevice is a signed-in device whose leaf slots hold what an
// earlier Keeper left there.
type earlierLeafDevice struct {
	*chatStateFixture
	account         *crypto.KeyPair
	active, pending proto.MLSLeafDeclaration
}

func newEarlierLeafDevice(t *testing.T, active, pending bool) *earlierLeafDevice {
	t.Helper()
	d := &earlierLeafDevice{chatStateFixture: newKeyPackageFixture(t)}
	_, d.account = seedActiveKeypairForRotateTest(t, d.deps.Store)
	bindLeafTestAccount(t, d.deps.Store)
	reason := proto.MLSLeafReasonEnroll
	if active {
		d.active = declareLeaf(t, d.deps, d.declareRequest(t, reason))
		if r := HandleMLSLeafPromote(d.deps, d.acceptance(t, d.active)); !r.Success {
			t.Fatal(r.Error)
		}
		reason = proto.MLSLeafReasonRotate
	}
	if pending {
		d.pending = declareLeaf(t, d.deps, d.declareRequest(t, reason))
		key := pendingLeafKey(t, d.deps.Store)
		key.Declaration = earlierLeafExtension(t, key.Declaration)
		if err := keychain.SaveMLSLeafPending(d.deps.Store, key); err != nil {
			t.Fatal(err)
		}
	}
	if active {
		key := storedLeafKey(t, d.deps.Store)
		key.Declaration = earlierLeafExtension(t, key.Declaration)
		if err := keychain.SaveMLSLeafKey(d.deps.Store, key); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func (d *earlierLeafDevice) declareRequest(t *testing.T, reason string) proto.MLSLeafDeclareRequest {
	t.Helper()
	req := leafDeclareRequest(reason)
	now := d.clock.now().Unix()
	req.NotBefore, req.NotAfter = now, now+proto.MLSLeafMaxValiditySeconds
	req.ChallengeToken = leafChallenge(req.AccountID, req.DeviceID, now+proto.MLSLeafChallengeTTLSeconds)
	req.ServerSignature, req.ServerKeyVersion = d.signed(t, req.ChallengeToken)
	return req
}

func (d *earlierLeafDevice) acceptance(t *testing.T, decl proto.MLSLeafDeclaration) proto.MLSLeafPromoteRequest {
	t.Helper()
	accept := acceptanceFor(decl)
	accept.ServerSignature, accept.ServerKeyVersion = d.signed(t, accept.AcceptanceToken)
	return accept
}

func (d *earlierLeafDevice) stagedStatement(t *testing.T, decl proto.MLSLeafDeclaration) bool {
	t.Helper()
	id, err := keychain.PendingKeyTransparencyEventID([]byte(decl.SignatureKey))
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.deps.Store.Get(config.Service, config.KeyTransparencyPendingEventPrefix+id)
	if err != nil && !errors.Is(err, keychain.ErrSecretNotFound) {
		t.Fatal(err)
	}
	return err == nil
}

// usingCalls is one call of each action that would sign or build with the
// active leaf. handoverFP is the leaf the handover names.
func (d *earlierLeafDevice) usingCalls(t *testing.T, handoverFP string) map[string]func() proto.BaseResponse {
	t.Helper()
	permit := d.unsignedPermit()
	permit.AccountID = leafTestAccountID
	permit = d.sign(t, permit)
	calls := map[string]func() proto.BaseResponse{
		proto.ActionMLSLeafHandoverSign: func() proto.BaseResponse {
			return HandleMLSLeafHandoverSign(d.deps, handoverSignRequest(t, d.account, handoverFP))
		},
		proto.MLSDeviceRevokeSign: func() proto.BaseResponse {
			return HandleMLSDeviceRevokeSign(d.deps, proto.MLSDeviceRevokeSignRequest{AccountID: leafTestAccountID, DeviceID: handoverTestNewDevice})
		},
		proto.MLSKeyPackageGenerate: func() proto.BaseResponse {
			return HandleMLSKeyPackageGenerate(d.deps, d.keyPackageRequest(t, 1, ""))
		},
	}
	for _, c := range mlsChatCases() {
		calls[c.action] = func() proto.BaseResponse { return c.handler(d.deps, chatMarshal(t, c.request(permit))) }
	}
	return calls
}

func TestEarlierOwnLeafIsALeafTheDeviceDoesNotHave(t *testing.T) {
	for name, slots := range map[string]struct{ active, pending bool }{
		"stale active":  {true, false},
		"stale pending": {false, true},
		"both":          {true, true},
	} {
		t.Run(name+"/status", func(t *testing.T) {
			d := newEarlierLeafDevice(t, slots.active, slots.pending)
			before := leafSlots(t, d.deps.Store)
			if got := leafStatus(t, d.deps); got != (proto.MLSLeafStatusResponseData{}) {
				t.Fatalf("status = %+v, want no leaf", got)
			}
			if leafSlots(t, d.deps.Store) != before {
				t.Fatal("status changed the slots")
			}
		})

		// The answer of every using action is the one of an empty device. The
		// chat actions and mls_key_package_generate reach the leaf only in a
		// build with the MLS library; without it both devices answer that.
		t.Run(name+"/use", func(t *testing.T) {
			// The empty device goes first: the chat state root is a setting of
			// the process, so only the newest fixture's is in effect.
			without := map[string]proto.BaseResponse{}
			for action, call := range newEarlierLeafDevice(t, false, false).usingCalls(t, strings.Repeat("a", 64)) {
				without[action] = call()
			}
			d := newEarlierLeafDevice(t, slots.active, slots.pending)
			named := strings.Repeat("a", 64)
			if slots.active {
				named = d.active.SignatureKeyFingerprint
			}
			before := leafSlots(t, d.deps.Store)
			for action, call := range d.usingCalls(t, named) {
				got, want := call(), without[action]
				if got.Success || got.Data != nil || want.Success || got.ErrorCode != want.ErrorCode || got.Error != want.Error {
					t.Errorf("%s: %s %q, without a leaf %s %q", action, got.ErrorCode, got.Error, want.ErrorCode, want.Error)
				}
			}
			if leafSlots(t, d.deps.Store) != before {
				t.Fatal("a refused use changed the slots")
			}
			if n := d.poolSize(t, leafTestAccountID); n != 0 {
				t.Fatalf("%d key packages were made", n)
			}
		})

		// No acceptance makes an earlier entry active, not even one that names
		// it.
		t.Run(name+"/promote", func(t *testing.T) {
			d := newEarlierLeafDevice(t, slots.active, slots.pending)
			before := leafSlots(t, d.deps.Store)
			for _, decl := range []proto.MLSLeafDeclaration{d.active, d.pending} {
				if decl.SignatureKey == "" {
					continue
				}
				if r := HandleMLSLeafPromote(d.deps, d.acceptance(t, decl)); r.Success || r.ErrorCode != string(errs.ErrCodeValidation) {
					t.Fatalf("promote of an earlier entry: %+v", r)
				}
			}
			if leafSlots(t, d.deps.Store) != before {
				t.Fatal("a refused promote changed the slots")
			}
		})

		t.Run(name+"/abort", func(t *testing.T) {
			d := newEarlierLeafDevice(t, slots.active, slots.pending)
			before := leafSlots(t, d.deps.Store)
			if !slots.pending {
				if r := abortPending(t, d.deps, d.active.SignatureKeyFingerprint); r.Success || r.ErrorCode != string(errs.ErrCodeChatMLSLeafPendingChanged) {
					t.Fatalf("abort with nothing pending: %+v", r)
				}
				return
			}
			if !d.stagedStatement(t, d.pending) {
				t.Fatal("the fixture staged no statement")
			}
			if r := abortPending(t, d.deps, d.pending.SignatureKeyFingerprint); !r.Success {
				t.Fatalf("abort: %+v", r)
			}
			if after := leafSlots(t, d.deps.Store); after[1] != "" || after[0] != before[0] {
				t.Fatal("the abort did not remove exactly the pending entry")
			}
			if d.stagedStatement(t, d.pending) {
				t.Fatal("the staged statement stayed behind")
			}
		})

		for _, reason := range []string{proto.MLSLeafReasonEnroll, proto.MLSLeafReasonRotate} {
			t.Run(name+"/declare "+reason, func(t *testing.T) {
				d := newEarlierLeafDevice(t, slots.active, slots.pending)
				before := leafSlots(t, d.deps.Store)
				if slots.active {
					d.seedPool(t, d.active.SignatureKeyFingerprint, 0x10, 2)
				}
				fresh := declareLeaf(t, d.deps, d.declareRequest(t, reason))
				if fresh.SignatureKey == d.active.SignatureKey || fresh.SignatureKey == d.pending.SignatureKey || fresh.Reason != reason || fresh.SignatureKeyAlg != "ed25519" {
					t.Fatalf("declare did not start fresh: %+v", fresh)
				}
				if leafSlots(t, d.deps.Store)[0] != before[0] {
					t.Fatal("declare touched the active slot")
				}
				if slots.pending && d.stagedStatement(t, d.pending) {
					t.Fatal("the replaced entry's statement stayed behind")
				}
				if !d.stagedStatement(t, fresh) {
					t.Fatal("the new statement was not staged")
				}
				if again := declareLeaf(t, d.deps, d.declareRequest(t, reason)); again != fresh {
					t.Fatal("a retry minted another key")
				}
				r := HandleMLSLeafPromote(d.deps, d.acceptance(t, fresh))
				if !r.Success || !r.Data.(proto.MLSLeafPromoteResponseData).Promoted {
					t.Fatalf("promote: %+v", r)
				}
				status := leafStatus(t, d.deps)
				if !status.HasActive || status.HasPending || status.ActiveFingerprint != fresh.SignatureKeyFingerprint {
					t.Fatalf("status = %+v", status)
				}
				if key := storedLeafKey(t, d.deps.Store); !strings.HasPrefix(string(key.Declaration), `{"v":2,`) {
					t.Fatalf("the active extension is %.20s", key.Declaration)
				}
				if n := d.poolSize(t, leafTestAccountID); n != 0 {
					t.Fatalf("%d key packages of the earlier leaf survived", n)
				}
				// The new leaf is used like any other.
				calls := d.usingCalls(t, fresh.SignatureKeyFingerprint)
				for _, action := range []string{proto.ActionMLSLeafHandoverSign, proto.MLSDeviceRevokeSign} {
					if r := calls[action](); !r.Success {
						t.Errorf("%s with the new leaf: %s %s", action, r.ErrorCode, r.Error)
					}
				}
				if r := calls[proto.MLSKeyPackageGenerate](); r.Success != mls.Available() {
					t.Errorf("key packages for the new leaf: %+v", r)
				}
			})
		}
	}
}

// A leaf this Keeper declared stays active while an earlier pending entry
// beside it is ignored and replaced.
func TestEarlierPendingLeafBesideACurrentOne(t *testing.T) {
	d := newEarlierLeafDevice(t, false, false)
	active := declareLeaf(t, d.deps, d.declareRequest(t, proto.MLSLeafReasonEnroll))
	if r := HandleMLSLeafPromote(d.deps, d.acceptance(t, active)); !r.Success {
		t.Fatal(r.Error)
	}
	old := declareLeaf(t, d.deps, d.declareRequest(t, proto.MLSLeafReasonRotate))
	key := pendingLeafKey(t, d.deps.Store)
	key.Declaration = earlierLeafExtension(t, key.Declaration)
	if err := keychain.SaveMLSLeafPending(d.deps.Store, key); err != nil {
		t.Fatal(err)
	}
	if got := leafStatus(t, d.deps); !got.HasActive || got.HasPending || got.ActiveFingerprint != active.SignatureKeyFingerprint {
		t.Fatalf("status = %+v", got)
	}
	// The same acceptance again is still a duplicate promote.
	if r := HandleMLSLeafPromote(d.deps, d.acceptance(t, active)); !r.Success || r.Data.(proto.MLSLeafPromoteResponseData).Promoted {
		t.Fatalf("duplicate promote: %+v", r)
	}
	if r := HandleMLSLeafDeclare(d.deps, d.declareRequest(t, proto.MLSLeafReasonEnroll)); r.Success || r.ErrorCode != string(errs.ErrCodeValidation) {
		t.Fatalf("enroll over a current leaf: %+v", r)
	}
	if !d.stagedStatement(t, old) {
		t.Fatal("a refused declare removed the earlier entry's statement")
	}
	if fresh := declareLeaf(t, d.deps, d.declareRequest(t, proto.MLSLeafReasonRotate)); fresh.SignatureKey == old.SignatureKey {
		t.Fatal("the earlier pending key was resumed")
	}
}

// Damage is not age: an entry whose declaration does not decode keeps
// answering storage_failure and is neither hidden nor replaced. The account
// and device check also stands for an earlier entry.
func TestDamagedOwnLeafIsNotAnEarlierOne(t *testing.T) {
	damages := map[string]func(t *testing.T, current []byte) []byte{
		"truncated":         func(t *testing.T, c []byte) []byte { return c[:len(c)-2] },
		"truncated earlier": func(t *testing.T, c []byte) []byte { e := earlierLeafExtension(t, c); return e[:len(e)-2] },
		"current without its label": func(t *testing.T, c []byte) []byte {
			return []byte(strings.Replace(string(c), `"signature_key_alg":"ed25519",`, "", 1))
		},
		"a version of no Keeper": func(t *testing.T, c []byte) []byte {
			return []byte(strings.Replace(string(c), `{"v":2,`, `{"v":0,`, 1))
		},
		"a version not yet known": func(t *testing.T, c []byte) []byte {
			return []byte(strings.Replace(string(c), `{"v":2,`, `{"v":3,`, 1))
		},
	}
	storageFailure := func(t *testing.T, what string, r proto.BaseResponse) {
		t.Helper()
		if r.Success || r.Data != nil || r.ErrorCode != string(errs.ErrCodeStorageFailure) {
			t.Errorf("%s: %+v", what, r)
		}
	}
	for name, damage := range damages {
		t.Run(name+"/active", func(t *testing.T) {
			d := newEarlierLeafDevice(t, false, false)
			decl := declareLeaf(t, d.deps, d.declareRequest(t, proto.MLSLeafReasonEnroll))
			if r := HandleMLSLeafPromote(d.deps, d.acceptance(t, decl)); !r.Success {
				t.Fatal(r.Error)
			}
			key := storedLeafKey(t, d.deps.Store)
			key.Declaration = damage(t, key.Declaration)
			if err := keychain.SaveMLSLeafKey(d.deps.Store, key); err != nil {
				t.Fatal(err)
			}
			before := leafSlots(t, d.deps.Store)
			storageFailure(t, "status", HandleMLSLeafStatus(d.deps, leafStatusRequest()))
			storageFailure(t, "promote", HandleMLSLeafPromote(d.deps, d.acceptance(t, decl)))
			if r := HandleMLSLeafDeclare(d.deps, d.declareRequest(t, proto.MLSLeafReasonEnroll)); r.Success || r.ErrorCode != string(errs.ErrCodeValidation) {
				t.Errorf("enroll over a damaged leaf: %+v", r)
			}
			if mls.Available() {
				storageFailure(t, "key packages", HandleMLSKeyPackageGenerate(d.deps, d.keyPackageRequest(t, 1, "")))
			}
			if leafSlots(t, d.deps.Store) != before {
				t.Error("a refusal changed the slots")
			}
		})
		t.Run(name+"/pending", func(t *testing.T) {
			d := newEarlierLeafDevice(t, false, false)
			decl := declareLeaf(t, d.deps, d.declareRequest(t, proto.MLSLeafReasonEnroll))
			key := pendingLeafKey(t, d.deps.Store)
			key.Declaration = damage(t, key.Declaration)
			if err := keychain.SaveMLSLeafPending(d.deps.Store, key); err != nil {
				t.Fatal(err)
			}
			before := leafSlots(t, d.deps.Store)
			storageFailure(t, "status", HandleMLSLeafStatus(d.deps, leafStatusRequest()))
			storageFailure(t, "declare", HandleMLSLeafDeclare(d.deps, d.declareRequest(t, proto.MLSLeafReasonEnroll)))
			storageFailure(t, "promote", HandleMLSLeafPromote(d.deps, d.acceptance(t, decl)))
			storageFailure(t, "abort", abortPending(t, d.deps, decl.SignatureKeyFingerprint))
			if leafSlots(t, d.deps.Store) != before || !d.stagedStatement(t, decl) {
				t.Error("a refusal changed the entry")
			}
		})
	}

	t.Run("an earlier entry of another device", func(t *testing.T) {
		d := newEarlierLeafDevice(t, true, false)
		key := storedLeafKey(t, d.deps.Store)
		key.DeviceID = handoverTestNewDevice
		if err := keychain.SaveMLSLeafKey(d.deps.Store, key); err != nil {
			t.Fatal(err)
		}
		if r := HandleMLSLeafDeclare(d.deps, d.declareRequest(t, proto.MLSLeafReasonRotate)); r.Success || r.ErrorCode != string(errs.ErrCodeValidation) {
			t.Fatalf("declare over another device's leaf: %+v", r)
		}
	})
}

// The staged log statement is filed under the declaration's signature_key,
// which abort and declare rebuild from the stored public key.
func TestAPendingLeafsPublicKeyIsItsDeclaredKey(t *testing.T) {
	d := newEarlierLeafDevice(t, false, false)
	decl := declareLeaf(t, d.deps, d.declareRequest(t, proto.MLSLeafReasonEnroll))
	if got := base64.StdEncoding.EncodeToString(pendingLeafKey(t, d.deps.Store).PublicKey); got != decl.SignatureKey {
		t.Fatalf("stored key %s, declared %s", got, decl.SignatureKey)
	}
}
