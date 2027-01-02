// bundle.go — the plaintext of recovery_wrapped_keeper: an account's two
// private keys and the commitment to its personal DEK in one container,
// encrypted as a whole under the RK24 wrap key.
//
//	{"v":3,"signing_key":"<PKCS#8 PEM>","encryption_key":"<PKCS#8 PEM>","personal_dek_commitment":"<hex64>"}
//
// signing_key is the account's identity. The commitment is here because only
// the RK24 opens or makes a bundle: a recovered device learns from it which
// DEK is the account's, whoever stored a password wrap meanwhile. Both functions work on byte slices
// the caller can wipe; encoding/json would leave copies of the private keys
// in strings and in a decoder's buffer, so the builder writes the one fixed
// form itself and the parser lets encoding/json only split the object.

package recoverykey

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/dragpass/keeper/internal/keystore/crypto"
)

const (
	bundleVersion       = "3"
	bundleSigningKey    = "signing_key"
	bundleEncryptionKey = "encryption_key"
	bundleCommitment    = "personal_dek_commitment"

	commitmentLength = 64

	bundlePEMHeader = "-----BEGIN PRIVATE KEY-----\n"
	bundlePEMFooter = "-----END PRIVATE KEY-----\n"
)

// ErrBundleMalformed: the value is not a v3 recovery bundle, or what the
// builder was given is not two PKCS#8 PEMs and a commitment. It says nothing about the content.
var ErrBundleMalformed = errors.New("recovery bundle is not in the expected form")

// BuildBundle returns the bundle plaintext of the two PKCS#8 PEMs and the
// personal DEK commitment (lowercase hex SHA-256, not a secret).
//
// The caller wipes the returned buffer and its own two inputs. No other copy
// is made.
func BuildBundle(signingKeyPEM, encryptionKeyPEM []byte, dekCommitment string) ([]byte, error) {
	if !isPrivateKeyPEM(signingKeyPEM) || !isPrivateKeyPEM(encryptionKeyPEM) || !isCommitment([]byte(dekCommitment)) {
		return nil, ErrBundleMalformed
	}
	// Each newline becomes two bytes. The capacity covers everything, so no
	// append reallocates and leaves a copy of a key behind.
	size := 160 + len(signingKeyPEM) + len(encryptionKeyPEM) +
		bytes.Count(signingKeyPEM, []byte{'\n'}) + bytes.Count(encryptionKeyPEM, []byte{'\n'})
	out := make([]byte, 0, size)
	out = append(out, `{"v":`+bundleVersion+`,"`+bundleSigningKey+`":"`...)
	out = appendEscapedPEM(out, signingKeyPEM)
	out = append(out, `","`+bundleEncryptionKey+`":"`...)
	out = appendEscapedPEM(out, encryptionKeyPEM)
	return append(out, `","`+bundleCommitment+`":"`+dekCommitment+`"}`...), nil
}

// ParseBundle splits a decrypted bundle into the two PKCS#8 PEMs and the
// commitment. It refuses anything else: a bare PEM, another version, a missing,
// empty, repeated or unknown field, trailing data, a PEM that holds no key,
// one key in both places.
//
// The caller wipes plaintext and, on success, both returned keys. On
// failure nothing is returned and every copy made here is wiped.
func ParseBundle(plaintext []byte) (signingKeyPEM, encryptionKeyPEM []byte, dekCommitment string, err error) {
	// Four names and three strings. A PEM holds no quote, so more of them mean
	// a repeated or unknown field. Checked before decoding: the map would
	// drop the first copy of a repeated key without wiping it.
	if bytes.Count(plaintext, []byte{'"'}) != 14 {
		return nil, nil, "", ErrBundleMalformed
	}
	// Unmarshal reads plaintext in place and copies each raw value once,
	// into the map.
	var fields map[string]json.RawMessage
	err = json.Unmarshal(plaintext, &fields)
	defer func() {
		for _, raw := range fields {
			zeroize(raw)
		}
	}()
	if err != nil || len(fields) != 4 || string(fields["v"]) != bundleVersion {
		return nil, nil, "", ErrBundleMalformed
	}
	signingKeyPEM = unescapePEM(fields[bundleSigningKey])
	encryptionKeyPEM = unescapePEM(fields[bundleEncryptionKey])
	commitment := unescapePEM(fields[bundleCommitment])
	if !isPrivateKeyPEM(signingKeyPEM) || !isPrivateKeyPEM(encryptionKeyPEM) || !isCommitment(commitment) {
		zeroize(signingKeyPEM)
		zeroize(encryptionKeyPEM)
		return nil, nil, "", ErrBundleMalformed
	}
	if same, err := crypto.SamePrivateKey(signingKeyPEM, encryptionKeyPEM); err != nil || same {
		zeroize(signingKeyPEM)
		zeroize(encryptionKeyPEM)
		return nil, nil, "", ErrBundleMalformed
	}
	return signingKeyPEM, encryptionKeyPEM, string(commitment), nil
}

func isCommitment(value []byte) bool {
	if len(value) != commitmentLength {
		return false
	}
	for _, c := range value {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// isPrivateKeyPEM checks the frame and the alphabet of one PKCS#8 PEM block.
// Whether the key inside is one its role accepts is checked where it is used.
func isPrivateKeyPEM(value []byte) bool {
	if !bytes.HasPrefix(value, []byte(bundlePEMHeader)) || !bytes.HasSuffix(value, []byte(bundlePEMFooter)) ||
		len(value) <= len(bundlePEMHeader)+len(bundlePEMFooter) {
		return false
	}
	for _, c := range value[len(bundlePEMHeader) : len(value)-len(bundlePEMFooter)] {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '+', c == '/', c == '=', c == '\n':
		default:
			return false
		}
	}
	return true
}

func appendEscapedPEM(out, pem []byte) []byte {
	for _, c := range pem {
		if c == '\n' {
			out = append(out, '\\', 'n')
			continue
		}
		out = append(out, c)
	}
	return out
}

// unescapePEM reads a raw JSON string whose only escape is \n, the only one a
// PEM needs. It returns nil for anything else.
func unescapePEM(raw []byte) []byte {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return nil
	}
	raw = raw[1 : len(raw)-1]
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '\\' {
			i++
			if i == len(raw) || raw[i] != 'n' {
				zeroize(out)
				return nil
			}
			c = '\n'
		}
		out = append(out, c)
	}
	return out
}
