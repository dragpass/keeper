package handlers

import (
	"encoding/base64"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// The recovery key proof of an operator ceremony (docs/protocol.md, "Operator
// recovery proof"). The App opens a server-signed request and fetches the
// result; the person answers it in `dragpass-keeper operator recovery-key`,
// the only place the RK24 is typed. Nothing here sees the RK24, and nothing
// here writes a keyring slot: this is not an account recovery.

// HandleOperatorRecoveryProofOpen checks a request and keeps it, in memory,
// as the one the command will show.
func HandleOperatorRecoveryProofOpen(d Deps, req proto.OperatorRecoveryProofOpenRequest) proto.BaseResponse {
	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}
	if d.OperatorRecoveryProofs == nil {
		return operatorProofStoreMissing()
	}
	request, err := proto.ParseOperatorRecoveryRequest(req.ChallengeToken)
	if err != nil {
		return errs.Response(err)
	}
	if ok, response := checkServerSig(d, req.ChallengeToken, req.Signature, req.ServerKeyVersion, "operator recovery proof open"); !ok {
		return response
	}
	if response, ok := requestIsCurrent(d, request.IssuedAt, request.ExpiresAt); !ok {
		return response
	}
	account, response, ok := operatorProofAccount(d, request)
	if !ok {
		return response
	}
	entry := operatorProofEntry{token: req.ChallengeToken, request: request}
	if request.Step == proto.OperatorRecoveryStepRecord {
		entry.alias, entry.wrapped = account.alias, req.WrappedKeeperB64
	}
	if err := d.OperatorRecoveryProofs.open(entry, d.Now()); err != nil {
		return errs.CodeResponse(errs.ErrCodeValidation, err.Error())
	}
	d.Logger.Printf("operator recovery proof open: step=%s challenge_id=%s", request.Step, request.ChallengeID)
	return proto.BaseResponse{Success: true, Data: proto.OperatorRecoveryProofOpenResponseData{ExpiresAtMs: request.ExpiresAt * 1000}}
}

// HandleOperatorRecoveryProofResult reports the state of a request and hands
// its proof out once.
func HandleOperatorRecoveryProofResult(d Deps, req proto.OperatorRecoveryProofResultRequest) proto.BaseResponse {
	if d.OperatorRecoveryProofs == nil {
		return operatorProofStoreMissing()
	}
	entry, found := d.OperatorRecoveryProofs.peek(req.ChallengeID, d.Now())
	if !found {
		return operatorProofNotOpen()
	}
	if _, response, ok := operatorProofAccount(d, entry.request); !ok {
		return response
	}
	if entry.result.State == proto.OperatorRecoveryStateDone {
		d.OperatorRecoveryProofs.forget(req.ChallengeID)
	}
	return proto.BaseResponse{Success: true, Data: entry.result}
}

// HandleOperatorCommand serves the terminal command.
func HandleOperatorCommand(d Deps, req proto.OperatorCommandRequest) proto.BaseResponse {
	if d.OperatorRecoveryProofs == nil {
		return operatorProofStoreMissing()
	}
	switch req.Op {
	case proto.OperatorCommandRead:
		entry, found := d.OperatorRecoveryProofs.waiting(d.Now())
		if !found {
			return operatorProofNotOpen()
		}
		if _, response, ok := operatorProofAccount(d, entry.request); !ok {
			return response
		}
		return proto.BaseResponse{Success: true, Data: proto.OperatorCommandReadData{
			ChallengeToken: entry.token, Alias: entry.alias, WrappedKeeperB64: entry.wrapped,
		}}
	case proto.OperatorCommandCancel:
		cancelled := proto.OperatorRecoveryProofResultResponseData{State: proto.OperatorRecoveryStateCancelled}
		if !d.OperatorRecoveryProofs.finish(req.ChallengeID, cancelled, d.Now()) {
			return operatorProofNotOpen()
		}
		d.Logger.Printf("operator recovery proof cancelled: challenge_id=%s", req.ChallengeID)
		return proto.BaseResponse{Success: true}
	case proto.OperatorCommandComplete:
		return completeOperatorProof(d, req)
	default:
		return errs.CodeResponse(errs.ErrCodeValidation, "unknown operator command operation")
	}
}

// completeOperatorProof takes what the command made from the typed key. It
// verifies all of it itself, so a result the server would refuse never
// reaches the App.
func completeOperatorProof(d Deps, req proto.OperatorCommandRequest) proto.BaseResponse {
	entry, found := d.OperatorRecoveryProofs.waiting(d.Now())
	if !found || entry.request.ChallengeID != req.ChallengeID {
		return operatorProofNotOpen()
	}
	publicKey, err := proto.DecodeOperatorRecoveryPublicKey(req.VerifierPublicKey)
	if err != nil {
		return errs.Response(err)
	}
	proof, err := base64.StdEncoding.DecodeString(req.Proof)
	if err != nil || !crypto.RecoveryProofKey.ValidSignature(proof) {
		return errs.CodeResponse(errs.ErrCodeValidation, "proof: must be the Base64 of an Ed25519 signature")
	}
	if crypto.RecoveryProofKey.Verify(publicKey, []byte(entry.token), proof) != nil {
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "the proof is not a signature over this request")
	}
	account, response, ok := operatorProofAccount(d, entry.request)
	if !ok {
		return response
	}
	result := proto.OperatorRecoveryProofResultResponseData{
		State: proto.OperatorRecoveryStateDone, Proof: base64.StdEncoding.EncodeToString(proof), VerifierPublicKey: req.VerifierPublicKey,
	}
	if entry.request.Step == proto.OperatorRecoveryStepRecord {
		if result.VerifierSignature, err = checkOperatorVerifierSignature(account, req); err != nil {
			return errs.CodeResponse(errs.ErrCodeCryptoFailure, "the public key is not signed by the account key")
		}
	} else if req.VerifierSignature != "" {
		return errs.CodeResponse(errs.ErrCodeValidation, "verifier_signature: must be absent in this step")
	} else if fingerprint, err := proto.OperatorRecoveryVerifierFingerprint(req.VerifierPublicKey); err != nil || fingerprint != entry.request.VerifierFingerprint {
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "the proof is by another key than the recorded one")
	}
	if !d.OperatorRecoveryProofs.finish(req.ChallengeID, result, d.Now()) {
		return operatorProofNotOpen()
	}
	d.Logger.Printf("operator recovery proof complete: step=%s challenge_id=%s", entry.request.Step, entry.request.ChallengeID)
	return proto.BaseResponse{Success: true}
}

// checkOperatorVerifierSignature takes the signature the command made with the
// account key it opened with the typed RK24. This process signs nothing here:
// whoever holds the local secret can send a completion, and would otherwise
// get the account key's signature over a public key of their own.
func checkOperatorVerifierSignature(account signedInAccount, req proto.OperatorCommandRequest) (string, error) {
	signature, err := base64.StdEncoding.DecodeString(req.VerifierSignature)
	if err != nil {
		return "", err
	}
	publicKey, err := crypto.AccountSigningKey.ParsePublic(account.publicKey)
	if err != nil {
		return "", err
	}
	if err := crypto.VerifySignature(publicKey, proto.OperatorRecoveryVerifierCanonical(req.ChallengeID, req.VerifierPublicKey), signature); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(signature), nil
}

// operatorProofAccount checks that the request is for the account this device
// is signed in to, with the account key it holds, and returns that account.
func operatorProofAccount(d Deps, request proto.OperatorRecoveryRequest) (signedInAccount, proto.BaseResponse, bool) {
	return signedInAccountWithKey(d, request.AccountID, request.AccountKeyFingerprint)
}

func operatorProofNotOpen() proto.BaseResponse {
	return errs.CodeResponse(errs.ErrCodeNotFound, "no such operator recovery proof request is open")
}

func operatorProofStoreMissing() proto.BaseResponse {
	return errs.CodeResponse(errs.ErrCodeInternal, "operator recovery proof store unavailable")
}
