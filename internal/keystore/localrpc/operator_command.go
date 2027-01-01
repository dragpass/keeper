package localrpc

import (
	"encoding/json"
	"errors"
	"syscall"
	"time"

	"github.com/dragpass/keeper/internal/keystore/localsecret"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// operatorCommandChannel is the sealed channel of `dragpass-keeper operator
// recovery-key` to the running Keeper. It is the native proxy's protocol (a
// health challenge the owner answers, then messages sealed to that owner)
// under a key of its own, so neither channel's key opens the other.
const operatorCommandChannel = "/v1/operator-command"

// ErrOperatorCommandNoKeeper: nothing listens on the Keeper's address.
var ErrOperatorCommandNoKeeper = errors.New("Keeper is not running")

// OperatorCommandError is a refusal the running Keeper answered.
type OperatorCommandError struct{ Code, Message string }

func (e *OperatorCommandError) Error() string { return e.Message }

// OperatorCommand talks to one proven Keeper. The recovery key never goes
// through it: proto.OperatorCommandRequest has no field for one.
type OperatorCommand struct{ proxy *NativeProxy }

// DialOperatorCommand proves the Keeper at address before anything is read
// from it or sent to it.
func DialOperatorCommand(address string, secret localsecret.Secret) (*OperatorCommand, error) {
	proxy := &NativeProxy{address: address, channel: operatorCommandChannel, key: secret.OperatorCommandKey(), now: time.Now}
	if err := proxy.prove(); err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) || isConnectionRefused(err) {
			return nil, ErrOperatorCommandNoKeeper
		}
		return nil, err
	}
	return &OperatorCommand{proxy: proxy}, nil
}

// Read returns the request that waits for an answer.
func (c *OperatorCommand) Read() (proto.OperatorCommandReadData, error) {
	var data proto.OperatorCommandReadData
	response, err := c.send(proto.OperatorCommandRequest{Op: proto.OperatorCommandRead})
	if err != nil {
		return data, err
	}
	raw, err := json.Marshal(response.Data)
	if err != nil {
		return data, err
	}
	return data, json.Unmarshal(raw, &data)
}

// Complete hands the answer over. verifierSignatureB64 is empty except in the
// record step.
func (c *OperatorCommand) Complete(challengeID, proofB64, publicKeyB64, verifierSignatureB64 string) error {
	_, err := c.send(proto.OperatorCommandRequest{
		Op: proto.OperatorCommandComplete, ChallengeID: challengeID, Proof: proofB64, VerifierPublicKey: publicKeyB64,
		VerifierSignature: verifierSignatureB64,
	})
	return err
}

func (c *OperatorCommand) Cancel(challengeID string) error {
	_, err := c.send(proto.OperatorCommandRequest{Op: proto.OperatorCommandCancel, ChallengeID: challengeID})
	return err
}

func (c *OperatorCommand) send(request proto.OperatorCommandRequest) (proto.BaseResponse, error) {
	message, err := json.Marshal(request)
	if err != nil {
		return proto.BaseResponse{}, err
	}
	response, err := c.proxy.Forward(message)
	if err != nil {
		return proto.BaseResponse{}, err
	}
	if !response.Success {
		return proto.BaseResponse{}, &OperatorCommandError{Code: response.ErrorCode, Message: response.Error}
	}
	return response, nil
}
