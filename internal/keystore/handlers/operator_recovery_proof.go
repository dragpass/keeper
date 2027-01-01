package handlers

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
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
	now := d.Now()
	if request.IssuedAt > now.Unix()+proto.DisplayDecisionClockSkewSeconds {
		return errs.CodeResponse(errs.ErrCodeValidation, "the request is dated in the future; check this computer's clock and try again")
	}
	if now.Unix() >= request.ExpiresAt {
		return errs.CodeResponse(errs.ErrCodeValidation, "the request has expired")
	}
	alias, response, ok := operatorProofAccount(d, request)
	if !ok {
		return response
	}
	entry := operatorProofEntry{token: req.ChallengeToken, request: request}
	if request.Step == proto.OperatorRecoveryStepRecord {
		entry.alias, entry.wrapped = alias, req.WrappedKeeperB64
	}
	if err := d.OperatorRecoveryProofs.open(entry, now); err != nil {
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
// verifies the proof itself, so a result the server would refuse never
// reaches the App, and signs the public key in the record step.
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
	if err != nil || len(proof) != ed25519.SignatureSize {
		return errs.CodeResponse(errs.ErrCodeValidation, "proof: must be the Base64 of an Ed25519 signature")
	}
	if !ed25519.Verify(publicKey, []byte(entry.token), proof) {
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "the proof is not a signature over this request")
	}
	if _, response, ok := operatorProofAccount(d, entry.request); !ok {
		return response
	}
	result := proto.OperatorRecoveryProofResultResponseData{
		State: proto.OperatorRecoveryStateDone, Proof: base64.StdEncoding.EncodeToString(proof), VerifierPublicKey: req.VerifierPublicKey,
	}
	if entry.request.Step == proto.OperatorRecoveryStepRecord {
		signature, response, ok := signOperatorVerifier(d, entry.request, req.VerifierPublicKey)
		if !ok {
			return response
		}
		result.VerifierSignature = signature
	} else if fingerprint, err := proto.OperatorRecoveryVerifierFingerprint(req.VerifierPublicKey); err != nil || fingerprint != entry.request.VerifierFingerprint {
		return errs.CodeResponse(errs.ErrCodeCryptoFailure, "the proof is by another key than the recorded one")
	}
	if !d.OperatorRecoveryProofs.finish(req.ChallengeID, result, d.Now()) {
		return operatorProofNotOpen()
	}
	d.Logger.Printf("operator recovery proof complete: step=%s challenge_id=%s", entry.request.Step, entry.request.ChallengeID)
	return proto.BaseResponse{Success: true}
}

// signOperatorVerifier signs the public key with the account key, after
// checking that the key it signs with is the one the request names.
func signOperatorVerifier(d Deps, request proto.OperatorRecoveryRequest, publicKeyB64 string) (string, proto.BaseResponse, bool) {
	private, err := getPrivateKeySecure(d.Store)
	if err != nil {
		return "", errs.CodeResponse(errs.ErrCodeStorageFailure, "failed to read the account key"), false
	}
	defer private.Destroy()
	fingerprint, err := AccountKeyFingerprintOfPrivatePEM(private.Bytes())
	if err != nil || fingerprint != request.AccountKeyFingerprint {
		return "", operatorProofOtherKey(), false
	}
	signature, err := signDataSecure(private, proto.OperatorRecoveryVerifierCanonical(request.ChallengeID, publicKeyB64))
	if err != nil {
		return "", errs.CodeResponse(errs.ErrCodeCryptoFailure, "failed to sign the public key"), false
	}
	return signature, proto.BaseResponse{}, true
}

// AccountKeyFingerprintOfPrivatePEM is the account key fingerprint of the
// public half of privateKeyPEM.
func AccountKeyFingerprintOfPrivatePEM(privateKeyPEM []byte) (string, error) {
	private, err := crypto.ParsePrivateKey(string(privateKeyPEM))
	if err != nil {
		return "", errors.New("not an account private key")
	}
	public, err := crypto.PublicKeyToPEM(&private.PublicKey)
	if err != nil {
		return "", err
	}
	return crypto.AccountKeyFingerprint([]byte(public)), nil
}

// operatorProofAccount checks that the request is for the account this device
// is signed in to, with the account key it holds, and returns its alias.
func operatorProofAccount(d Deps, request proto.OperatorRecoveryRequest) (string, proto.BaseResponse, bool) {
	binding, found, err := keychain.GetAccountBinding(d.Store)
	if err != nil {
		return "", errs.CodeResponse(errs.ErrCodeStorageFailure, "failed to read the signed-in account"), false
	}
	if !found || binding.SignedOut || binding.AccountID != request.AccountID {
		return "", errs.CodeResponse(errs.ErrCodeValidation, "the request is not for the account signed in on this device"), false
	}
	publicKey, err := keychain.GetPublicKey(d.Store)
	if errors.Is(err, keychain.ErrSecretNotFound) {
		return "", operatorProofOtherKey(), false
	}
	if err != nil {
		return "", errs.CodeResponse(errs.ErrCodeStorageFailure, "failed to read the account key"), false
	}
	if crypto.AccountKeyFingerprint([]byte(publicKey)) != request.AccountKeyFingerprint {
		return "", operatorProofOtherKey(), false
	}
	return binding.Alias, proto.BaseResponse{}, true
}

func operatorProofOtherKey() proto.BaseResponse {
	return errs.CodeResponse(errs.ErrCodeValidation, "the request is not for the account key on this device")
}

func operatorProofNotOpen() proto.BaseResponse {
	return errs.CodeResponse(errs.ErrCodeNotFound, "no such operator recovery proof request is open")
}

func operatorProofStoreMissing() proto.BaseResponse {
	return errs.CodeResponse(errs.ErrCodeInternal, "operator recovery proof store unavailable")
}
