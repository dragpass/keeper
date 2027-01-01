// refresh_server_keys.go — when the Extension forwards the server's
// `GET /api/v1/system/server-keys` response as-is, the Keeper verifies the
// root signature over the whole server key set and installs it: the PEM slot
// of every version and the set record that names which versions are usable,
// which is active and in what window.

package handlers

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"

	"github.com/dragpass/keeper/internal/keystore/anchor"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// ServerKeySetEntryInput is one key of the served set.
type ServerKeySetEntryInput struct {
	Version       uint   `json:"version"`
	PublicKeyPEM  string `json:"public_key_pem"`
	NotBeforeUnix int64  `json:"not_before_unix"`
	NotAfterUnix  int64  `json:"not_after_unix"`
}

// ServerKeySetInput is the served set with its root signature.
type ServerKeySetInput struct {
	Format        string                   `json:"format"`
	Sequence      uint64                   `json:"sequence"`
	IssuedAtUnix  int64                    `json:"issued_at_unix"`
	ActiveVersion uint                     `json:"active_version"`
	Keys          []ServerKeySetEntryInput `json:"keys"`
	RootSignature string                   `json:"root_signature"`
}

// RefreshServerKeysRequest is the action input, the same object as the
// server response's `data`.
type RefreshServerKeysRequest struct {
	RootPublicKeyFingerprint string            `json:"root_public_key_fingerprint"`
	KeySet                   ServerKeySetInput `json:"key_set"`
}

// Validate checks the shape of the set before anything else.
func (r RefreshServerKeysRequest) Validate() error {
	_, err := r.KeySet.signedContent()
	return err
}

// signedContent checks the shape of the set and returns it as the root
// signs it: each PEM replaced by its SHA-256.
func (s ServerKeySetInput) signedContent() (anchor.ServerKeySet, error) {
	if s.Format != anchor.ServerKeySetFormat {
		return anchor.ServerKeySet{}, fmt.Errorf("key_set.format %q is not %s", s.Format, anchor.ServerKeySetFormat)
	}
	for i, k := range s.Keys {
		if err := checkServerPublicKeyPEM(k.PublicKeyPEM); err != nil {
			return anchor.ServerKeySet{}, fmt.Errorf("keys[%d] (v%d): %w", i, k.Version, err)
		}
	}
	set := anchor.ServerKeySet{
		Sequence:      s.Sequence,
		IssuedAt:      s.IssuedAtUnix,
		ActiveVersion: s.ActiveVersion,
		Entries:       make([]anchor.ServerKeySetEntry, 0, len(s.Keys)),
	}
	for _, k := range s.Keys {
		set.Entries = append(set.Entries, anchor.ServerKeySetEntry{
			Version:   k.Version,
			PEMSHA256: keychain.PEMSHA256(k.PublicKeyPEM),
			NotBefore: k.NotBeforeUnix,
			NotAfter:  k.NotAfterUnix,
		})
	}
	return set, set.Validate()
}

// checkServerPublicKeyPEM accepts exactly one PKIX `PUBLIC KEY` PEM block
// holding a key the server key role accepts. ariadne's rootsig.ParsePublicKeyPEM also takes a
// PKCS#1 `RSA PUBLIC KEY` block, but the verifier here parses PKIX only, so
// such a key would install and then never verify; Keeper refuses it up
// front.
func checkServerPublicKeyPEM(text string) error {
	block, rest := pem.Decode([]byte(text))
	if block == nil {
		return errors.New("public_key_pem is not a PEM public key")
	}
	if bytes.Contains(rest, []byte("-----BEGIN")) {
		return errors.New("public_key_pem has more than one PEM block")
	}
	if block.Type != "PUBLIC KEY" {
		return fmt.Errorf("public_key_pem block type %q is not a PKIX public key", block.Type)
	}
	switch _, err := crypto.ServerKey.ParsePublic(text); {
	case err == nil:
		return nil
	case errors.Is(err, crypto.ErrKeyAlgorithm):
		return errors.New("public_key_pem is not an RSA key")
	case errors.Is(err, crypto.ErrKeyParameters):
		return errors.New("public_key_pem key size is not accepted")
	default:
		return errors.New("public_key_pem is a malformed PKIX public key")
	}
}

// RefreshServerKeysResponseData is the action response.
type RefreshServerKeysResponseData struct {
	UpdatedVersions []uint `json:"updated_versions"`
	ActiveVersion   uint   `json:"active_version"`
	RootVerified    bool   `json:"root_verified"`
	Rejected        []uint `json:"rejected"`
	Sequence        uint64 `json:"sequence"`
}

// HandleRefreshServerKeys installs a root-verified server key set.
func HandleRefreshServerKeys(d Deps, req RefreshServerKeysRequest) proto.BaseResponse {
	d.Logger.Println("refresh_server_keys request processing...")

	set, err := req.KeySet.signedContent()
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeValidation, "validation: "+err.Error())
	}

	rootPEM, err := anchor.RootPublicKeyPEM()
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeInternal, "load embedded root: "+err.Error())
	}
	if rootPEM == "" && !anchor.UnverifiedServerKeysAllowed() {
		// Nothing could tell this key set from one any local caller made
		// up, and every server-signed decision is verified with these keys.
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "no root public key is built in; server keys cannot be verified")
	}
	payload, err := anchor.BuildServerKeySetPayload(set)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeValidation, "validation: "+err.Error())
	}

	rootVerified := false
	if rootPEM != "" {
		embeddedFp, err := anchor.ComputeRootKeyFingerprint()
		if err != nil {
			return errs.CodeResponse(errs.ErrCodeInternal, "compute root fingerprint: "+err.Error())
		}
		if req.RootPublicKeyFingerprint == "" {
			return errs.CodeResponse(errs.ErrCodeValidation, "root pubkey embedded but server response has no fingerprint")
		}
		if req.RootPublicKeyFingerprint != embeddedFp {
			return errs.CodeResponse(errs.ErrCodeCryptoFailure, fmt.Sprintf("root fingerprint mismatch: server=%s embedded=%s",
				req.RootPublicKeyFingerprint, embeddedFp))
		}
		if req.KeySet.RootSignature == "" {
			return errs.CodeResponse(errs.ErrCodeValidation, "key_set.root_signature missing; required when a root key is built in")
		}
		sig, err := base64.StdEncoding.DecodeString(req.KeySet.RootSignature)
		if err != nil {
			return errs.CodeResponse(errs.ErrCodeValidation, "decode key_set.root_signature: "+err.Error())
		}
		if err := anchor.VerifyServerKeyRootSignature(payload, sig); err != nil {
			return errs.CodeResponse(errs.ErrCodeCryptoFailure, "key set root signature: "+err.Error())
		}
		rootVerified = true
	}

	var resp proto.BaseResponse
	if err := keychain.WithKeychainProcessLock(d.Store, func() error {
		resp = installServerKeySet(d, req, set, keychain.PEMSHA256(string(payload)), rootVerified)
		return nil
	}); err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "keychain lock: "+err.Error())
	}
	return resp
}

// installServerKeySet compares the verified set with the installed one and
// installs it. It runs under the keychain process lock, so no other Keeper
// process installs a set between the comparison and the writes.
func installServerKeySet(d Deps, req RefreshServerKeysRequest, set anchor.ServerKeySet, payloadSHA256 string, rootVerified bool) proto.BaseResponse {
	stored, err := keychain.GetServerKeySetRecord(d.Store)
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "read installed server key set: "+err.Error())
	}
	var storedSequence uint64
	if stored != nil {
		storedSequence = stored.Sequence
	}
	done := func(updated []uint) proto.BaseResponse {
		d.Logger.Printf("refresh_server_keys done — sequence=%d updated=%v active=v%d root_verified=%v",
			set.Sequence, updated, set.ActiveVersion, rootVerified)
		return proto.BaseResponse{
			Success: true,
			Data: RefreshServerKeysResponseData{
				UpdatedVersions: updated,
				ActiveVersion:   set.ActiveVersion,
				RootVerified:    rootVerified,
				Rejected:        []uint{},
				Sequence:        set.Sequence,
			},
		}
	}

	switch {
	case set.Sequence < storedSequence:
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, fmt.Sprintf("key set sequence %d is older than the installed sequence %d", set.Sequence, storedSequence))
	case set.Sequence == storedSequence:
		if stored.PayloadSHA256 != payloadSHA256 {
			return errs.CodeResponse(errs.ErrCodeCryptoFailure, fmt.Sprintf("key set sequence %d is installed with other content", set.Sequence))
		}
		// The installed set sent again: rewrite only the slots that no
		// longer hold the PEM the record names, so a damaged slot heals on
		// the next routine refresh. The record already says this.
		repaired := make([]uint, 0)
		for i, k := range req.KeySet.Keys {
			if cur, err := keychain.GetServerPublicKeyByVersion(d.Store, k.Version); err == nil && keychain.PEMSHA256(cur) == set.Entries[i].PEMSHA256 {
				continue
			}
			if err := keychain.SaveServerPublicKeyForVersion(d.Store, k.Version, k.PublicKeyPEM); err != nil {
				return errs.CodeResponse(errs.ErrCodeStorageFailure, fmt.Sprintf("save server key slot v%d: %v", k.Version, err))
			}
			repaired = append(repaired, k.Version)
		}
		return done(repaired)
	}

	// A version keeps its public key for good: a newer set that gives an
	// installed version another key is not a rotation but a substitution.
	// The server only adds versions above every existing one, so the
	// highest installed version is a high-water mark: a version the
	// installed set does not name must be above it, or it is a retired
	// version coming back, possibly with another key.
	if stored != nil {
		highest := stored.Keys[len(stored.Keys)-1].Version
		for _, e := range set.Entries {
			prev, ok := stored.Entry(e.Version)
			if ok && prev.PEMSHA256 != e.PEMSHA256 {
				return errs.CodeResponse(errs.ErrCodeCryptoFailure, fmt.Sprintf("key set gives installed version v%d another public key", e.Version))
			}
			if !ok && e.Version <= highest {
				return errs.CodeResponse(errs.ErrCodeCryptoFailure, fmt.Sprintf("key set adds v%d, not above the highest installed version v%d", e.Version, highest))
			}
		}
	}

	// Slots first, then the record as the commit point: until the record is
	// written, a slot of a new version is not named by anything, and a slot
	// of a known version is rewritten with the PEM it already had.
	record := keychain.ServerKeySetRecord{
		Format:        keychain.ServerKeySetRecordFormat,
		Sequence:      set.Sequence,
		PayloadSHA256: payloadSHA256,
		ActiveVersion: set.ActiveVersion,
	}
	updated := make([]uint, 0, len(req.KeySet.Keys))
	inSet := make(map[uint]bool, len(set.Entries))
	for i, k := range req.KeySet.Keys {
		if err := keychain.SaveServerPublicKeyForVersion(d.Store, k.Version, k.PublicKeyPEM); err != nil {
			return errs.CodeResponse(errs.ErrCodeStorageFailure, fmt.Sprintf("save server key slot v%d: %v", k.Version, err))
		}
		updated = append(updated, k.Version)
		inSet[k.Version] = true
		e := set.Entries[i]
		record.Keys = append(record.Keys, keychain.ServerKeySetRecordEntry{
			Version: e.Version, PEMSHA256: e.PEMSHA256, NotBefore: e.NotBefore, NotAfter: e.NotAfter,
		})
	}
	if err := keychain.SaveServerKeySetRecord(d.Store, record); err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "save server key set record: "+err.Error())
	}
	if err := keychain.SaveRootPublicKeyFingerprint(d.Store, req.RootPublicKeyFingerprint); err != nil {
		d.Logger.Printf("warn: failed to pin root fingerprint: %v", err)
	}

	// Retired versions: the record no longer names them, so they are
	// already unusable; removing their slots is housekeeping. Candidates are
	// the versions the previous record named and the bootstrap v1 slot.
	retired := map[uint]bool{1: true}
	if stored != nil {
		for _, e := range stored.Keys {
			retired[e.Version] = true
		}
	}
	for _, v := range sortedVersions(retired) {
		if inSet[v] {
			continue
		}
		if err := keychain.DeleteServerPublicKeyForVersion(d.Store, v); err != nil && !errors.Is(err, keychain.ErrSecretNotFound) {
			d.Logger.Printf("warn: could not remove the slot of retired server key v%d", v)
		}
	}
	return done(updated)
}

func sortedVersions(m map[uint]bool) []uint {
	out := make([]uint, 0, len(m))
	for v := range m {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}
