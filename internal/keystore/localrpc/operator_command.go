package localrpc

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"syscall"
	"time"

	"github.com/dragpass/keeper/internal/keystore/localsecret"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/secure"
)

// operatorCommandChannel is the sealed channel of the terminal commands
// `dragpass-keeper operator recovery-key` and `dragpass-keeper account
// replace-recovery-key` to the running Keeper. It is the native proxy's protocol (a
// health challenge the owner answers, then messages sealed to that owner)
// under a key of its own, so neither channel's key opens the other.
const operatorCommandChannel = "/v1/operator-command"

// ErrOperatorCommandNoKeeper: nothing listens on the Keeper's address.
var ErrOperatorCommandNoKeeper = errors.New("Keeper is not running")

// OperatorCommandError is a refusal the running Keeper answered.
type OperatorCommandError struct{ Code, Message string }

func (e *OperatorCommandError) Error() string { return e.Message }

// OperatorCommand talks to one proven Keeper. A recovery key never goes
// through it: neither message type has a field for one.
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
	return data, remarshal(response.Data, &data)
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

// ReadReissue returns the recovery key re-issue that waits for the password.
func (c *OperatorCommand) ReadReissue() (proto.AccountCommandReissueReadData, error) {
	var data proto.AccountCommandReissueReadData
	response, err := c.send(proto.AccountCommandRequest{Op: proto.AccountCommandReissueRead})
	if err != nil {
		return data, err
	}
	return data, remarshal(response.Data, &data)
}

// ConfirmReissue has the running Keeper check the password. The caller keeps
// and wipes password.
func (c *OperatorCommand) ConfirmReissue(challengeID string, password []byte) (proto.AccountCommandReissueConfirmData, error) {
	var data proto.AccountCommandReissueConfirmData
	message, err := reissueConfirmMessage(challengeID, password)
	if err != nil {
		return data, err
	}
	defer secure.Zeroize(message)
	response, err := c.forward(message)
	if err != nil {
		return data, err
	}
	return data, remarshal(response.Data, &data)
}

// reissueConfirmMessage is the JSON of a proto.AccountCommandRequest, written
// into one buffer the caller wipes: encoding/json would leave the password in
// a buffer it reuses.
func reissueConfirmMessage(challengeID string, password []byte) ([]byte, error) {
	head, err := json.Marshal(proto.AccountCommandRequest{Op: proto.AccountCommandReissueConfirm, ChallengeID: challengeID})
	if err != nil {
		return nil, err
	}
	const field = `,"password_b64":"`
	message := make([]byte, 0, len(head)+len(field)+base64.StdEncoding.EncodedLen(len(password))+2)
	message = append(message, head[:len(head)-1]...)
	message = append(message, field...)
	message = base64.StdEncoding.AppendEncode(message, password)
	return append(message, `"}`...), nil
}

func (c *OperatorCommand) CancelReissue(challengeID string) error {
	_, err := c.send(proto.AccountCommandRequest{Op: proto.AccountCommandReissueCancel, ChallengeID: challengeID})
	return err
}

func (c *OperatorCommand) send(request any) (proto.BaseResponse, error) {
	message, err := json.Marshal(request)
	if err != nil {
		return proto.BaseResponse{}, err
	}
	return c.forward(message)
}

func (c *OperatorCommand) forward(message []byte) (proto.BaseResponse, error) {
	response, err := c.proxy.Forward(message)
	if err != nil {
		return proto.BaseResponse{}, err
	}
	if !response.Success {
		return proto.BaseResponse{}, &OperatorCommandError{Code: response.ErrorCode, Message: response.Error}
	}
	return response, nil
}
