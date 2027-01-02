// archive_split_journal.go — the durable record of an archive split.
//
// A split result carries every wrapped share (about 3 KB per recipient),
// far over the smallest keychain value size the vendored go-keyring accepts
// (keychain.ItemValueLimit). The record is therefore one small manifest item
// plus the JSON encoding of the result cut into parts:
//
//	archive_quorum_split_pending:<private slot>             manifest
//	archive_quorum_split_pending:<private slot>:part:<i>    part i of n
//
// The manifest holds everything finalization, abandonment, status and the
// reconfiguration readers need (operation, request digest, key fingerprint,
// binding, state, share count, shares digest), so only a split retry reads
// the parts. Each part names the operation, the SHA-256 of the whole result
// encoding, its index and the part count. A retry checks every part against
// the manifest, refuses a missing, extra, foreign or reordered part, and
// checks the reassembled bytes against the whole digest.
//
// Write order: the manifest in state "writing", then parts 0..n-1, then the
// manifest in the prepared state. Only a prepared record is ever returned to
// a caller, so a "writing" manifest proves its shares never left Keeper.
// Delete order: parts from the highest index down, then the manifest. While
// the manifest exists the parts present are a prefix 0..k-1, and no part
// outlives its manifest.
//
// Unreleased development builds stored the whole result in the manifest
// item itself (no "v" field). Such a record is read as a legacy view: a
// split never returns or replaces it, while status, finalization, closure
// and the reconfiguration readers act on it as before, writing a state
// change back in its own form, so it is never converted.

package handlers

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/dragpass/keeper/config"
	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

const (
	archiveSplitManifestVersion = 2
	// archiveSplitJournalWriting marks a manifest whose parts are being
	// written; its shares were never returned.
	archiveSplitJournalWriting = "writing"
	// archiveSplitPartBytes is the result bytes per part. With the part
	// header (under 160 bytes) every part stays below keychain.ItemValueLimit.
	archiveSplitPartBytes = 2048
	// archiveSplitMaxParts bounds the part count read from a manifest. A
	// split accepts at most 32 recipients, about 46 parts with RSA-2048
	// recipient and archive keys; longer keys need more.
	archiveSplitMaxParts   = 512
	archiveSplitPartDomain = "dragpass.archive.split.part|1"
)

// errArchiveSplitJournalInconsistent: a record that does not parse, does not
// match its manifest, or is incomplete. Never repaired automatically.
var errArchiveSplitJournalInconsistent = errors.New("archive split journal inconsistent")

// archiveSplitJournal is the manifest.
type archiveSplitJournal struct {
	Version        int                 `json:"v"`
	OperationID    string              `json:"operation_id"`
	RequestDigest  string              `json:"request_digest"`
	KeyFingerprint string              `json:"key_fingerprint"`
	Binding        archiveSplitBinding `json:"binding"`
	// State is "writing" until every part is written, then empty (prepared)
	// until finalization starts deleting.
	State        string `json:"state,omitempty"`
	ShareCount   int    `json:"share_count"`
	SharesDigest string `json:"shares_digest"`
	ResultDigest string `json:"result_digest"`
	PartCount    int    `json:"part_count"`

	// legacyResult is set only for a record in the unreleased single-item
	// form; ShareCount and SharesDigest are then derived from it.
	legacyResult *proto.ArchiveKeySplitResponseData
}

// legacyArchiveSplitJournal is the unreleased single-item form.
type legacyArchiveSplitJournal struct {
	OperationID    string                            `json:"operation_id"`
	RequestDigest  string                            `json:"request_digest"`
	KeyFingerprint string                            `json:"key_fingerprint"`
	Binding        archiveSplitBinding               `json:"binding"`
	State          string                            `json:"state,omitempty"`
	Result         proto.ArchiveKeySplitResponseData `json:"result"`
}

func (j archiveSplitJournal) legacy() bool { return j.legacyResult != nil }

func archiveSplitJournalAccount(slot keychain.ArchiveKeySlot) string {
	return "archive_quorum_split_pending:" + slot.PrivateAccount
}

func archiveSplitPartAccount(slot keychain.ArchiveKeySlot, index int) string {
	return archiveSplitJournalAccount(slot) + ":part:" + strconv.Itoa(index)
}

// decodeArchiveSplitJournal parses a manifest or a legacy single-item
// record; anything else is errArchiveSplitJournalInconsistent.
func decodeArchiveSplitJournal(raw string) (archiveSplitJournal, error) {
	var probe struct {
		Version int             `json:"v"`
		Result  json.RawMessage `json:"result"`
	}
	if json.Unmarshal([]byte(raw), &probe) != nil {
		return archiveSplitJournal{}, errArchiveSplitJournalInconsistent
	}
	if probe.Version == 0 && len(probe.Result) > 0 {
		return decodeLegacyArchiveSplitJournal(raw)
	}
	var j archiveSplitJournal
	if json.Unmarshal([]byte(raw), &j) != nil || j.Version != archiveSplitManifestVersion {
		return archiveSplitJournal{}, errArchiveSplitJournalInconsistent
	}
	switch j.State {
	case "", archiveSplitJournalWriting, archiveSplitJournalDeleting, archiveSplitJournalCleanupPending:
	default:
		return archiveSplitJournal{}, errArchiveSplitJournalInconsistent
	}
	if j.OperationID == "" || j.KeyFingerprint == "" || !isLowerHex64(j.ResultDigest) ||
		!isLowerHex64(j.SharesDigest) || j.ShareCount < 1 || j.PartCount < 1 || j.PartCount > archiveSplitMaxParts {
		return archiveSplitJournal{}, errArchiveSplitJournalInconsistent
	}
	return j, nil
}

func decodeLegacyArchiveSplitJournal(raw string) (archiveSplitJournal, error) {
	var l legacyArchiveSplitJournal
	if json.Unmarshal([]byte(raw), &l) != nil || l.OperationID == "" || l.KeyFingerprint == "" ||
		l.KeyFingerprint != l.Result.KeyFingerprint || len(l.Result.Shares) == 0 {
		return archiveSplitJournal{}, errArchiveSplitJournalInconsistent
	}
	switch l.State {
	case "", archiveSplitJournalDeleting, archiveSplitJournalCleanupPending:
	default:
		return archiveSplitJournal{}, errArchiveSplitJournalInconsistent
	}
	return archiveSplitJournal{
		OperationID: l.OperationID, RequestDigest: l.RequestDigest, KeyFingerprint: l.KeyFingerprint,
		Binding: l.Binding, State: l.State, ShareCount: len(l.Result.Shares),
		SharesDigest: proto.ArchiveSplitSharesDigest(l.Result.Shares), legacyResult: &l.Result,
	}, nil
}

// loadArchiveSplitJournal reads the slot's manifest. found is false when
// there is none; a storage error is returned as is, a malformed record as
// errArchiveSplitJournalInconsistent.
func loadArchiveSplitJournal(store keychain.SecretStore, slot keychain.ArchiveKeySlot) (archiveSplitJournal, bool, error) {
	raw, err := store.Get(config.Service, archiveSplitJournalAccount(slot))
	if errors.Is(err, keychain.ErrSecretNotFound) {
		return archiveSplitJournal{}, false, nil
	}
	if err != nil {
		return archiveSplitJournal{}, false, err
	}
	j, err := decodeArchiveSplitJournal(raw)
	return j, true, err
}

// writeArchiveSplitJournal writes the manifest, or a legacy record back in
// its own form.
func writeArchiveSplitJournal(store keychain.SecretStore, slot keychain.ArchiveKeySlot, journal archiveSplitJournal) error {
	var record any = journal
	if journal.legacy() {
		record = legacyArchiveSplitJournal{
			OperationID: journal.OperationID, RequestDigest: journal.RequestDigest, KeyFingerprint: journal.KeyFingerprint,
			Binding: journal.Binding, State: journal.State, Result: *journal.legacyResult,
		}
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return store.Set(config.Service, archiveSplitJournalAccount(slot), string(encoded))
}

func encodeArchiveSplitPart(operationID, resultDigest string, index, count int, data []byte) string {
	return archiveSplitPartDomain + "|" + operationID + "|" + resultDigest + "|" +
		strconv.Itoa(index) + "|" + strconv.Itoa(count) + "|" + string(data)
}

// recordArchiveSplitPreparation writes a new record for result: the manifest
// in state "writing", the parts, then the manifest as prepared. journal
// carries the operation, request digest, key fingerprint and binding. A
// failure leaves a "writing" record that the next split discards.
func recordArchiveSplitPreparation(store keychain.SecretStore, slot keychain.ArchiveKeySlot, journal archiveSplitJournal, result proto.ArchiveKeySplitResponseData) error {
	encoded, err := json.Marshal(result)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(encoded)
	journal.Version = archiveSplitManifestVersion
	journal.State = archiveSplitJournalWriting
	journal.ShareCount = len(result.Shares)
	journal.SharesDigest = proto.ArchiveSplitSharesDigest(result.Shares)
	journal.ResultDigest = hex.EncodeToString(sum[:])
	journal.PartCount = (len(encoded) + archiveSplitPartBytes - 1) / archiveSplitPartBytes
	if journal.PartCount > archiveSplitMaxParts {
		return errors.New("archive split result too large")
	}
	if err := writeArchiveSplitJournal(store, slot, journal); err != nil {
		return err
	}
	for i := range journal.PartCount {
		end := min((i+1)*archiveSplitPartBytes, len(encoded))
		part := encodeArchiveSplitPart(journal.OperationID, journal.ResultDigest, i, journal.PartCount, encoded[i*archiveSplitPartBytes:end])
		if err := store.Set(config.Service, archiveSplitPartAccount(slot, i), part); err != nil {
			return err
		}
	}
	journal.State = ""
	return writeArchiveSplitJournal(store, slot, journal)
}

// readArchiveSplitResult reassembles a prepared record's result. A storage
// error is returned as is; any mismatch is errArchiveSplitJournalInconsistent.
func readArchiveSplitResult(store keychain.SecretStore, slot keychain.ArchiveKeySlot, journal archiveSplitJournal) (proto.ArchiveKeySplitResponseData, error) {
	var none proto.ArchiveKeySplitResponseData
	var whole strings.Builder
	for i := range journal.PartCount {
		raw, err := store.Get(config.Service, archiveSplitPartAccount(slot, i))
		if errors.Is(err, keychain.ErrSecretNotFound) {
			return none, errArchiveSplitJournalInconsistent
		}
		if err != nil {
			return none, err
		}
		fields := strings.SplitN(raw, "|", 7)
		if len(fields) != 7 || fields[0]+"|"+fields[1] != archiveSplitPartDomain ||
			fields[2] != journal.OperationID || fields[3] != journal.ResultDigest ||
			fields[4] != strconv.Itoa(i) || fields[5] != strconv.Itoa(journal.PartCount) ||
			len(fields[6]) == 0 || len(fields[6]) > archiveSplitPartBytes {
			return none, errArchiveSplitJournalInconsistent
		}
		whole.WriteString(fields[6])
	}
	// A part past the recorded count belongs to no complete record.
	if _, err := store.Get(config.Service, archiveSplitPartAccount(slot, journal.PartCount)); err == nil {
		return none, errArchiveSplitJournalInconsistent
	} else if !errors.Is(err, keychain.ErrSecretNotFound) {
		return none, err
	}
	encoded := whole.String()
	sum := sha256.Sum256([]byte(encoded))
	var result proto.ArchiveKeySplitResponseData
	if hex.EncodeToString(sum[:]) != journal.ResultDigest || json.Unmarshal([]byte(encoded), &result) != nil ||
		result.KeyFingerprint != journal.KeyFingerprint || len(result.Shares) != journal.ShareCount ||
		proto.ArchiveSplitSharesDigest(result.Shares) != journal.SharesDigest {
		return none, errArchiveSplitJournalInconsistent
	}
	// A record of a Keeper that did not label its shares. The server refuses
	// such a share, so the operation is cancelled and split again.
	for _, share := range result.Shares {
		if !crypto.ArchiveKey.AcceptsEnvelope(share.WrappingAlg) || !crypto.ShareProofKey.Accepts(share.ProofKeyAlg) {
			return none, errArchiveSplitJournalInconsistent
		}
	}
	return result, nil
}

// deleteArchiveSplitJournal removes the parts, highest index first, then the
// manifest. knownParts is the manifest's part count (0 when unknown); parts
// at or past it are found by probing upward until one is absent. It reports
// false, with what was not deleted still in place, when any read or delete
// did not complete.
func deleteArchiveSplitJournal(store keychain.SecretStore, slot keychain.ArchiveKeySlot, knownParts int) bool {
	top := knownParts
	for top < archiveSplitMaxParts {
		_, err := store.Get(config.Service, archiveSplitPartAccount(slot, top))
		if errors.Is(err, keychain.ErrSecretNotFound) {
			break
		}
		if err != nil {
			return false
		}
		top++
	}
	for i := top - 1; i >= 0; i-- {
		if !deleteSecretGone(store, archiveSplitPartAccount(slot, i)) {
			return false
		}
	}
	return deleteSecretGone(store, archiveSplitJournalAccount(slot))
}
