// Package recoverykey implements the RK24 format and KDF contract shared with
// the DragPass clients. Secrets passed to this package remain byte slices so
// callers can keep ownership explicit and zeroize them after use.
package recoverykey

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/pbkdf2"
)

const (
	Charset          = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	Length           = 24
	Version          = 1
	derivedKeyLength = 32
	pbkdf2Iterations = 600_000
)

func Normalize(input []byte) ([]byte, error) {
	normalized := make([]byte, 0, Length)
	count := 0
	for _, value := range input {
		switch value {
		case '-', ' ', '\t', '\n', '\r':
			continue
		}
		upper := byte(strings.ToUpper(string([]byte{value}))[0])
		if !strings.ContainsRune(Charset, rune(upper)) {
			zeroize(normalized)
			return nil, fmt.Errorf("recovery key contains invalid character")
		}
		// Only counted past the end: growing would leave a copy behind that
		// nobody wipes.
		if count++; count <= Length {
			normalized = append(normalized, upper)
		}
	}
	if count != Length {
		zeroize(normalized)
		return nil, fmt.Errorf("recovery key must be %d characters", Length)
	}
	return normalized, nil
}

func Derive(input []byte, alias string, version uint) (authSeedB64 string, wrapKey []byte, err error) {
	if alias == "" {
		return "", nil, errors.New("alias must not be empty")
	}
	if version == 0 {
		return "", nil, errors.New("recovery key version must be positive")
	}

	normalized, err := Normalize(input)
	if err != nil {
		return "", nil, err
	}
	defer zeroize(normalized)

	salt := []byte(alias)
	authSeed, err := hkdfBytes(normalized, salt, fmt.Sprintf("dragpass-recovery-auth-v%d", version))
	if err != nil {
		return "", nil, err
	}
	defer zeroize(authSeed)

	wrapKey, err = wrapKeyFrom(normalized, salt, version)
	if err != nil {
		return "", nil, err
	}
	return base64.StdEncoding.EncodeToString(authSeed), wrapKey, nil
}

// DeriveWrapKey is the wrap key half of Derive, for a check that only opens
// the wrapped account key: the auth seed, which can begin an account
// recovery, is not made.
func DeriveWrapKey(input []byte, alias string, version uint) ([]byte, error) {
	if alias == "" || version == 0 {
		return nil, errors.New("alias and recovery key version are required")
	}
	normalized, err := Normalize(input)
	if err != nil {
		return nil, err
	}
	defer zeroize(normalized)
	return wrapKeyFrom(normalized, []byte(alias), version)
}

func wrapKeyFrom(normalized, salt []byte, version uint) ([]byte, error) {
	wrapSeed, err := hkdfBytes(normalized, salt, fmt.Sprintf("dragpass-recovery-wrap-v%d", version))
	if err != nil {
		return nil, err
	}
	defer zeroize(wrapSeed)
	return pbkdf2.Key(wrapSeed, salt, pbkdf2Iterations, derivedKeyLength, sha256.New), nil
}

// OrgEmergencyAuthInfo is the HKDF info of the organization emergency recovery
// code seed. It differs from the account recovery info and the salt carries an
// "org:" prefix, so the same 24 characters never give an account recovery seed.
const OrgEmergencyAuthInfo = "dragpass-org-emergency-auth-v1"

// DeriveOrgEmergencySeed derives the 32-byte seed the server compares with the
// Argon2id hash it stored for the organization's emergency code. There is no
// wrap key: the code protects nothing, it only proves knowledge. The caller
// validates orgID and owns (and zeroizes) the returned bytes.
func DeriveOrgEmergencySeed(input []byte, orgID string) ([]byte, error) {
	if orgID == "" {
		return nil, errors.New("org id must not be empty")
	}
	normalized, err := Normalize(input)
	if err != nil {
		return nil, err
	}
	defer zeroize(normalized)
	return hkdfBytes(normalized, []byte("org:"+orgID), OrgEmergencyAuthInfo)
}

func hkdfBytes(input, salt []byte, info string) ([]byte, error) {
	return hkdf.Key(sha256.New, input, salt, info, derivedKeyLength)
}

func zeroize(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
