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

// accountChallenge is text the server signed and whose form is one no account
// statement has. Only acceptAccountChallenge and acceptAccountChallengeOrRequest
// make one.
type accountChallenge struct {
	token string
	form  func(string) error
}

// acceptAccountChallenge takes an opaque token only
// (proto.ValidateChallengeToken). It runs before any account key is read.
func acceptAccountChallenge(d Deps, token, sig string, version uint, context string) (accountChallenge, proto.BaseResponse, bool) {
	return acceptAccountChallengeOfForm(d, token, sig, version, context, proto.ValidateChallengeToken)
}

// acceptAccountChallengeOrRequest also takes a server request of a listed
// kind (proto.ValidateChallengeOrServerRequest). Only signchallengetoken uses
// it: the key rotation, recovery and pending sign-in actions sign with keys
// whose signature over anything but a token has no use to an honest server.
func acceptAccountChallengeOrRequest(d Deps, token, sig string, version uint, context string) (accountChallenge, proto.BaseResponse, bool) {
	return acceptAccountChallengeOfForm(d, token, sig, version, context, proto.ValidateChallengeOrServerRequest)
}

func acceptAccountChallengeOfForm(d Deps, token, sig string, version uint, context string, form func(string) error) (accountChallenge, proto.BaseResponse, bool) {
	// First, so that a request with an action of its own is named as one.
	if resp, refused := refuseDedicatedRequest(d, token, context); refused {
		return accountChallenge{}, resp, false
	}
	if err := form(token); err != nil {
		d.Logger.Println(context + " refused: the challenge has no form an account key signs")
		return accountChallenge{}, errs.Response(err), false
	}
	if ok, resp := verifyServerSig(d, token, sig, version, context); !ok {
		return accountChallenge{}, resp, false
	}
	return accountChallenge{token: token, form: form}, proto.BaseResponse{}, true
}

// valid repeats the form check at the moment of signing. A zero value, which
// no accept function made, signs nothing.
func (c accountChallenge) valid() error {
	if c.form == nil {
		return proto.ValidateChallengeToken("")
	}
	return c.form(c.token)
}

// sign signs the challenge with the account signing key in keyBuf.
func (c accountChallenge) sign(keyBuf *memguard.LockedBuffer) (string, error) {
	if err := c.valid(); err != nil {
		return "", err
	}
	return signDataSecure(keyBuf, c.token)
}

// signWith is sign for a key that is already parsed.
func (c accountChallenge) signWith(key *crypto.SigningPrivateKey) (string, error) {
	if err := c.valid(); err != nil {
		return "", err
	}
	signature, err := crypto.SignData(key, c.token)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(signature), nil
}
