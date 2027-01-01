// account_challenge.go — the one way from a request's challenge to an account
// signing key.

package handlers

import (
	"encoding/base64"

	"github.com/awnumar/memguard"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// accountChallenge is a challenge the server signed and whose form is one no
// account statement has (proto.ValidateChallengeToken). Only
// acceptAccountChallenge makes one.
type accountChallenge struct{ token string }

// acceptAccountChallenge runs before any account key is read.
func acceptAccountChallenge(d Deps, token, sig string, version uint, context string) (accountChallenge, proto.BaseResponse, bool) {
	// First, so that an operator recovery request is named as one.
	if resp, refused := refuseOperatorRequest(d, token, context); refused {
		return accountChallenge{}, resp, false
	}
	if err := proto.ValidateChallengeToken(token); err != nil {
		d.Logger.Println(context + " refused: the challenge is not an opaque token")
		return accountChallenge{}, errs.Response(err), false
	}
	if ok, resp := verifyServerSig(d, token, sig, version, context); !ok {
		return accountChallenge{}, resp, false
	}
	return accountChallenge{token}, proto.BaseResponse{}, true
}

// sign signs the challenge with the account signing key in keyBuf.
func (c accountChallenge) sign(keyBuf *memguard.LockedBuffer) (string, error) {
	if err := proto.ValidateChallengeToken(c.token); err != nil {
		return "", err
	}
	return signDataSecure(keyBuf, c.token)
}

// signWith is sign for a key that is already parsed.
func (c accountChallenge) signWith(key *crypto.SigningPrivateKey) (string, error) {
	if err := proto.ValidateChallengeToken(c.token); err != nil {
		return "", err
	}
	signature, err := crypto.SignData(key, c.token)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(signature), nil
}
