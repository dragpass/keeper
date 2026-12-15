package keychain

// Server public key storage schema:
//
//   server_public_key_v{N}                 PEM of version N
//   server_public_key_set                  the installed root-signed key set
//                                          (ServerKeySetRecord, JSON, no PEMs)
//   server_public_key_root_fingerprint     "sha256:..." pin of the root key
//
// The set record is the only source of which versions are usable, which is
// active and in what window. A slot not named by the record is never used.
// The legacy account server_public_key_active_version is neither read nor
// written; a value left by an older Keeper is inert.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/anchor"
)

// ErrServerKeyVersionNotFound is returned when the requested version is not
// usable here: with no set record, any version but 0 and 1 or an empty v1
// slot; with a record, a version the record does not name.
var ErrServerKeyVersionNotFound = errors.New("server public key version not found")

// ErrServerKeyNotValidAtThisTime is returned when the requested version is
// in the installed set but the local clock is outside its window (with
// ServerKeyClockSkew on both sides). The Extension refreshes once on it.
var ErrServerKeyNotValidAtThisTime = errors.New("server public key not valid at this time")

// ErrServerKeySlotMismatch is returned when a version's slot is missing or
// does not hash to the PEM SHA-256 the installed set names. Fail closed: a
// refresh of the same set rewrites the slot.
var ErrServerKeySlotMismatch = errors.New("server public key slot does not match the installed key set")

// ErrServerKeySetRecordCorrupt is returned when the set record exists but
// does not parse strictly. Every server signature check fails closed on it.
var ErrServerKeySetRecordCorrupt = errors.New("server key set record is corrupt")

// ServerKeyClockSkew is the tolerance on both ends of an entry's window.
const ServerKeyClockSkew = 5 * time.Minute

// ServerKeySetRecordFormat names the record layout.
const ServerKeySetRecordFormat = "dragpass-server-key-set-record-v1"

// ServerKeySetRecord is the installed set: what the root signed, minus the
// PEMs, which live in their version slots. PayloadSHA256 is the SHA-256 of
// the signed payload, so an identical resend is recognised.
type ServerKeySetRecord struct {
	Format        string                    `json:"format"`
	Sequence      uint64                    `json:"sequence"`
	PayloadSHA256 string                    `json:"payload_sha256"`
	ActiveVersion uint                      `json:"active_version"`
	Keys          []ServerKeySetRecordEntry `json:"keys"`
}

// ServerKeySetRecordEntry is one version of the installed set.
type ServerKeySetRecordEntry struct {
	Version   uint   `json:"version"`
	PEMSHA256 string `json:"pem_sha256"`
	NotBefore int64  `json:"not_before"`
	NotAfter  int64  `json:"not_after"`
}

// Entry returns the entry for version, if the record names it.
func (r *ServerKeySetRecord) Entry(version uint) (ServerKeySetRecordEntry, bool) {
	for _, e := range r.Keys {
		if e.Version == version {
			return e, true
		}
	}
	return ServerKeySetRecordEntry{}, false
}

func (r *ServerKeySetRecord) validate() error {
	if r.Format != ServerKeySetRecordFormat {
		return fmt.Errorf("format %q", r.Format)
	}
	if r.Sequence < 1 {
		return errors.New("sequence 0")
	}
	if !isLowerHexSHA256(r.PayloadSHA256) {
		return errors.New("payload_sha256")
	}
	if len(r.Keys) < 1 || len(r.Keys) > anchor.MaxServerKeySetEntries {
		return fmt.Errorf("%d keys", len(r.Keys))
	}
	active := false
	for i, e := range r.Keys {
		if e.Version < 1 || (i > 0 && e.Version <= r.Keys[i-1].Version) {
			return errors.New("versions not ascending")
		}
		if !isLowerHexSHA256(e.PEMSHA256) || e.NotBefore < 0 || e.NotBefore >= e.NotAfter {
			return fmt.Errorf("entry v%d", e.Version)
		}
		if e.Version == r.ActiveVersion {
			active = true
		}
	}
	if !active {
		return errors.New("active version not an entry")
	}
	return nil
}

func isLowerHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// PEMSHA256 is the lowercase hex SHA-256 of the PEM bytes verbatim, the form
// the set names each key by.
func PEMSHA256(pem string) string {
	sum := sha256.Sum256([]byte(pem))
	return hex.EncodeToString(sum[:])
}

// GetServerKeySetRecord returns the installed set record, nil when none is
// installed, or ErrServerKeySetRecordCorrupt (wrapped) when the stored value
// does not parse strictly. Any other store error is returned as is, so a
// read failure is never taken for "no record".
func GetServerKeySetRecord(store SecretStore) (*ServerKeySetRecord, error) {
	raw, err := store.Get(config.Service, config.DragPassServerPublicKeySetRecord)
	if errors.Is(err, ErrSecretNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read server key set record: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	var rec ServerKeySetRecord
	if err := dec.Decode(&rec); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrServerKeySetRecordCorrupt, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: trailing data", ErrServerKeySetRecordCorrupt)
	}
	if err := rec.validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrServerKeySetRecordCorrupt, err)
	}
	return &rec, nil
}

// SaveServerKeySetRecord writes the set record, the commit point of a
// refresh.
func SaveServerKeySetRecord(store SecretStore, rec ServerKeySetRecord) error {
	if err := rec.validate(); err != nil {
		return fmt.Errorf("invalid server key set record: %w", err)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return store.Set(config.Service, config.DragPassServerPublicKeySetRecord, string(raw))
}

func versionedServerKeyAccount(version uint) string {
	return fmt.Sprintf("%s%d", config.DragPassServerPublicKeyVersionedPrefix, version)
}

// SaveServerPublicKeyForVersion stores the PEM for the Nth version into the
// SecretStore.
func SaveServerPublicKeyForVersion(store SecretStore, version uint, pem string) error {
	if version == 0 {
		return errors.New("version must be >= 1")
	}
	if pem == "" {
		return errors.New("pem is empty")
	}
	return store.Set(config.Service, versionedServerKeyAccount(version), pem)
}

// GetServerPublicKeyByVersion reads the raw slot of the Nth version. It does
// not say whether the version is usable; server signature checks go through
// ResolveServerPublicKey.
func GetServerPublicKeyByVersion(store SecretStore, version uint) (string, error) {
	if version == 0 {
		return "", errors.New("version must be >= 1")
	}
	pem, err := store.Get(config.Service, versionedServerKeyAccount(version))
	if err != nil || pem == "" {
		return "", ErrServerKeyVersionNotFound
	}
	return pem, nil
}

// DeleteServerPublicKeyForVersion removes the slot of the Nth version.
func DeleteServerPublicKeyForVersion(store SecretStore, version uint) error {
	if version == 0 {
		return errors.New("version must be >= 1")
	}
	return store.Delete(config.Service, versionedServerKeyAccount(version))
}

// bootstrapServerKeyVersion is the version bootstrap seeds and the only one
// usable before a set is installed.
const bootstrapServerKeyVersion uint = 1

// ResolveServerPublicKey returns the PEM every server signature check uses
// for version (0 means the active version) at time now.
//
// With no set record, versions 0 and 1 resolve to the v1 slot, with no
// window and no comparison with the built-in key; any other version is not
// found. With a record, version 0 is its active version, a version it does
// not name is not found, a version outside its window (ServerKeyClockSkew
// either side) is ErrServerKeyNotValidAtThisTime, and a slot that does not
// hash to the entry is ErrServerKeySlotMismatch.
func ResolveServerPublicKey(store SecretStore, version uint, now time.Time) (string, error) {
	rec, err := GetServerKeySetRecord(store)
	if err != nil {
		return "", err
	}
	if rec == nil {
		if version != 0 && version != bootstrapServerKeyVersion {
			return "", ErrServerKeyVersionNotFound
		}
		return GetServerPublicKeyByVersion(store, bootstrapServerKeyVersion)
	}
	if version == 0 {
		version = rec.ActiveVersion
	}
	entry, ok := rec.Entry(version)
	if !ok {
		return "", ErrServerKeyVersionNotFound
	}
	if now.Before(time.Unix(entry.NotBefore, 0).Add(-ServerKeyClockSkew)) || now.After(time.Unix(entry.NotAfter, 0).Add(ServerKeyClockSkew)) {
		return "", ErrServerKeyNotValidAtThisTime
	}
	pem, err := GetServerPublicKeyByVersion(store, version)
	if err != nil || PEMSHA256(pem) != entry.PEMSHA256 {
		return "", ErrServerKeySlotMismatch
	}
	return pem, nil
}

// SaveRootPublicKeyFingerprint TOFU-pins the Root pubkey fingerprint.
// No-op on empty string (Root-not-configured environment).
func SaveRootPublicKeyFingerprint(store SecretStore, fp string) error {
	if fp == "" {
		return nil
	}
	return store.Set(config.Service, config.DragPassServerRootPublicKeyFingerprint, fp)
}

// GetRootPublicKeyFingerprint returns the fingerprint stored in the
// SecretStore, or "" if missing.
func GetRootPublicKeyFingerprint(store SecretStore) (string, error) {
	val, err := store.Get(config.Service, config.DragPassServerRootPublicKeyFingerprint)
	if err != nil {
		// keyring's not-found can surface as various error types, so
		// normalize to an empty value.
		return "", nil
	}
	return val, nil
}
