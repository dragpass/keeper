package anchor

import (
	"errors"
	"fmt"
	"strconv"
)

// ServerKeySetFormat names the payload the root key signs for one published
// server key set. It is also the `format` of the set on the wire.
const ServerKeySetFormat = "dragpass-server-key-set-v2"

// MaxServerKeySetEntries bounds a set, which keeps the keychain record that
// mirrors it under the smallest platform item limit (Windows).
const MaxServerKeySetEntries = 8

// ServerKeySetEntry is one `key=` line of the signed payload: a version, the
// lowercase hex SHA-256 of its public key PEM bytes, and the Unix seconds
// window in which Keeper accepts signatures made with it.
type ServerKeySetEntry struct {
	Version   uint
	PEMSHA256 string
	NotBefore int64
	NotAfter  int64
}

// ServerKeySet is the signed content of one published server key set.
type ServerKeySet struct {
	Sequence      uint64
	IssuedAt      int64
	ActiveVersion uint
	Entries       []ServerKeySetEntry
}

// Validate applies the payload rules every signed set must meet: sequence at
// least 1, 1 to MaxServerKeySetEntries entries in ascending unique version
// order, the active version among them, each window non-empty, and every
// number representable as an unsigned decimal.
func (s ServerKeySet) Validate() error {
	if s.Sequence < 1 {
		return errors.New("sequence must be >= 1")
	}
	if s.IssuedAt < 0 {
		return errors.New("issued_at must be >= 0")
	}
	if len(s.Entries) < 1 || len(s.Entries) > MaxServerKeySetEntries {
		return fmt.Errorf("a set has 1 to %d keys, got %d", MaxServerKeySetEntries, len(s.Entries))
	}
	activeFound := false
	for i, e := range s.Entries {
		if e.Version < 1 {
			return fmt.Errorf("keys[%d].version must be >= 1", i)
		}
		if i > 0 && e.Version <= s.Entries[i-1].Version {
			return fmt.Errorf("keys[%d].version %d is not above the previous version; keys must ascend with no duplicates", i, e.Version)
		}
		if !isLowerHexSHA256(e.PEMSHA256) {
			return fmt.Errorf("keys[%d] (v%d): pem sha256 must be 64 lowercase hex digits", i, e.Version)
		}
		if e.NotBefore < 0 {
			return fmt.Errorf("keys[%d] (v%d): not_before must be >= 0", i, e.Version)
		}
		if e.NotBefore >= e.NotAfter {
			return fmt.Errorf("keys[%d] (v%d): not_before must be before not_after", i, e.Version)
		}
		if e.Version == s.ActiveVersion {
			activeFound = true
		}
	}
	if !activeFound {
		return fmt.Errorf("active_version %d is not one of the keys", s.ActiveVersion)
	}
	return nil
}

// BuildServerKeySetPayload returns the exact bytes the root key signs, or an
// error for a set that breaks a payload rule. ariadne builds the same bytes
// with rootsig.SetPayload; both pin one test vector.
//
//	dragpass-server-key-set-v2\n
//	sequence=<decimal>\n
//	issued_at=<unix seconds>\n
//	active_version=<decimal>\n
//	key=<version>|<pem sha256 hex>|<not_before>|<not_after>\n   (one per entry)
func BuildServerKeySetPayload(set ServerKeySet) ([]byte, error) {
	if err := set.Validate(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 96+len(set.Entries)*96)
	out = append(out, ServerKeySetFormat...)
	out = append(out, "\nsequence="...)
	out = strconv.AppendUint(out, set.Sequence, 10)
	out = append(out, "\nissued_at="...)
	out = strconv.AppendInt(out, set.IssuedAt, 10)
	out = append(out, "\nactive_version="...)
	out = strconv.AppendUint(out, uint64(set.ActiveVersion), 10)
	out = append(out, '\n')
	for _, e := range set.Entries {
		out = append(out, "key="...)
		out = strconv.AppendUint(out, uint64(e.Version), 10)
		out = append(out, '|')
		out = append(out, e.PEMSHA256...)
		out = append(out, '|')
		out = strconv.AppendInt(out, e.NotBefore, 10)
		out = append(out, '|')
		out = strconv.AppendInt(out, e.NotAfter, 10)
		out = append(out, '\n')
	}
	return out, nil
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
