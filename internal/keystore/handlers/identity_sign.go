// identity_sign.go — two handlers that sign data with the account signing key.
//
//   HandleSignAliasWithTimestamp login flow (alias:timestamp signing)
//   HandleSignChallengeToken     login flow (signs server challenge, verifies server-sig)
//
// Public-key retrieval (HandleGetPublicKey / HandleGetServerPublicKey) lives
// in identity.go.

package handlers

import (
	"fmt"

	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// HandleSignAliasWithTimestamp handles alias with timestamp signing requests (login flow).
func HandleSignAliasWithTimestamp(d Deps, req proto.SignAliasWithTimestampRequest) proto.BaseResponse {
	d.Logger.Println("alias with timestamp signing request processing...")

	// Generate current timestamp via injected Clock — d.Now() falls back to
	// time.Now when Deps.Clock is unset (production wiring).
	timestamp := d.Now().Unix()

	// Get the Helper's private key into protected memory
	//
	// An unfinished promotion gets the same answer as no key: on not_found the
	// client signs in with the staged keys, and that sign-in finishes the
	// promotion. Its own code would end the login here.
	privKeyBuf, err := getSigningPrivateKeySecure(d.Store)
	if err != nil {
		d.Logger.Printf("alias signing error: no usable account key. device not registered: %v", err)
		return errs.CodeResponse(errs.ErrCodeNotFound, "device not registered. please complete signup first")
	}
	defer privKeyBuf.Destroy()

	// Create payload: Alias + ":" + Timestamp (matching server format)
	payload := fmt.Sprintf("%s:%d", req.Alias, timestamp)

	// Sign the payload using the Helper's private key (from protected memory)
	signatureBase64, err := signDataSecure(privKeyBuf, payload)
	if err != nil {
		d.Logger.Printf("alias signing error: failed to sign alias with timestamp: %v", err)
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "failed to sign alias with timestamp: "+err.Error())
	}

	d.Logger.Println("alias with timestamp signing successful")
	return proto.BaseResponse{Success: true, Data: proto.SignAliasWithTimestampResponseData{Signature: signatureBase64, Timestamp: timestamp}}
}

// HandleSignChallengeToken handles challenge token signing requests.
func HandleSignChallengeToken(d Deps, req proto.SignChallengeTokenRequest) proto.BaseResponse {
	d.Logger.Println("challenge token signing request processing...")

	// Wraps the 4-step server signature verification into a single helper call.
	if ok, resp := verifyServerSig(d, req.ChallengeToken, req.Signature, req.ServerKeyVersion, "challenge token signing"); !ok {
		return resp
	}

	// Get the Helper's private key into protected memory
	privKeyBuf, err := getSigningPrivateKeySecure(d.Store)
	if err != nil {
		d.Logger.Printf("challenge token signing error: failed to get private key: %v", err)
		return errs.Response(err) // ErrSecretNotFound → not_found
	}
	defer privKeyBuf.Destroy()

	// Sign the challenge token using Helper's private key (from protected memory)
	challengeSignatureBase64, err := signDataSecure(privKeyBuf, req.ChallengeToken)
	if err != nil {
		d.Logger.Printf("challenge token signing error: failed to sign challenge token: %v", err)
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "failed to sign challenge token: "+err.Error())
	}

	d.Logger.Println("challenge token signing successful")
	return proto.BaseResponse{Success: true, Data: proto.SignChallengeTokenResponseData{Signature: challengeSignatureBase64}}
}
