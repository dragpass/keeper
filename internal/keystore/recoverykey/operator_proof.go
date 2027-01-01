package recoverykey

import (
	"errors"

	"github.com/dragpass/keeper/internal/keystore/crypto"
)

// OperatorProofInfo is the HKDF info of the key pair that proves an RK24 in
// an operator ceremony. It differs from the infos of account recovery and of
// the emergency code, and the salt carries an "operator:" prefix, so neither a
// recovery's values nor an emergency code's give this key, and the reverse.
const OperatorProofInfo = "dragpass-operator-replacement-proof-v1"

// WithOperatorProofKey derives the crypto.RecoveryProofKey private key of
// the RK24 for the account it was recorded for and hands it to use. The key is
// wiped when use returns; use must not keep it. The caller owns (and wipes)
// input.
//
// derivationAccountID need not be an account of this machine: a recovery
// generation proves the replaced operator's key.
func WithOperatorProofKey(input []byte, derivationAccountID string, use func(private []byte) error) error {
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
	key, err := keyFromSeed(seed)
	if err != nil {
		return err
	}
	defer zeroize(key)
	return use(key)
}

// keyFromSeed wipes seed: the key holds its own copy.
func keyFromSeed(seed []byte) ([]byte, error) {
	defer zeroize(seed)
	return crypto.RecoveryProofKey.FromSeed(seed)
}
