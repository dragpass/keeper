package keystore

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"time"

	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/handlers"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// HandleOperatorCommand serves one message of the terminal commands that answer
// an open request: `dragpass-keeper operator recovery-key` and
// `dragpass-keeper account replace-recovery-key`. The local RPC server calls it
// only for a message sealed with the commands' own key. It is no action: App
// and Extension frames cannot reach it.
func (a *App) HandleOperatorCommand(ctx context.Context, msg []byte) proto.BaseResponse {
	var kind struct {
		Op string `json:"op"`
	}
	_ = json.Unmarshal(msg, &kind)
	if proto.IsAccountCommandOp(kind.Op) {
		return runCommand(a, ctx, msg, handlers.HandleAccountCommand)
	}
	return runCommand(a, ctx, msg, handlers.HandleOperatorCommand)
}

func runCommand[T any](a *App, ctx context.Context, msg []byte, handle func(handlers.Deps, T) proto.BaseResponse) proto.BaseResponse {
	var request T
	// The handler wipes what it takes over; a message refused before it gets
	// there has a typed password in it all the same.
	if typed, ok := any(&request).(interface{ Wipe() }); ok {
		defer typed.Wipe()
	}
	decoder := json.NewDecoder(bytes.NewReader(msg))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF {
		return errs.CodeResponse(errs.ErrCodeValidation, "invalid operator command message")
	}
	if refusal, ok := a.ensureKeyringUnlocked(ctx, time.Time{}); !ok {
		return a.logRefusedBeforeLock("operator command", refusal)
	}
	a.requestMu.Lock()
	defer a.requestMu.Unlock()
	if callerLeft(ctx) {
		return callerGone()
	}
	return handle(a.HandlersDeps(), request)
}
