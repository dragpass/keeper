package recoverykey

import (
	"crypto/ed25519"
	"errors"
)

// OperatorProofInfo is the HKDF info of the key pair that proves an RK24 in
// an operator ceremony. It differs from the infos of account recovery and of
// the emergency code, and the salt carries an "operator:" prefix, so neither a
// recovery's values nor an emergency code's give this key, and the reverse.
const OperatorProofInfo = "dragpass-operator-replacement-proof-v1"

// WithOperatorProofKey derives the Ed25519 key pair of the RK24 for the
// account the key was recorded for and hands it to use. The key is wiped when
// use returns; use must not keep it. The caller owns (and wipes) input.
//
// derivationAccountID need not be an account of this machine: a recovery
// generation proves the replaced operator's key.
func WithOperatorProofKey(input []byte, derivationAccountID string, use func(ed25519.PrivateKey) error) error {
	if derivationAccountID == "" {
		return errors.New("derivation account id must not be empty")
	}
	normalized, err := Normalize(input)
	if err != nil {
		return err
	}
	defer zeroize(normalized)
	seed, err := hkdfBytes(normalized, []byte("operator:"+derivationAccountID), OperatorProofInfo)
	if err != nil {
		return err
	}
	key := keyFromSeed(seed)
	defer zeroize(key)
	return use(key)
}

// keyFromSeed wipes seed: the key holds its own copy.
func keyFromSeed(seed []byte) ed25519.PrivateKey {
	defer zeroize(seed)
	return ed25519.NewKeyFromSeed(seed)
}
