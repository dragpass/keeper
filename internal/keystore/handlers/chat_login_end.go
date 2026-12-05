package handlers

import (
	"errors"

	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// HandleChatLoginEnd ends the App's chat login generation a normal logout
// names (lv75). After it, chat admission and lease claims under that
// generation are refused until the next sign-in commits another one, so a
// fresh tab of the profile cannot drive gated chat actions on the lease alone.
// An end naming another account or generation settles without a write; the
// account binding, and with it the Extension's sign-in, is never touched.
// It is not lease-gated (chatFree): the logging-out tab may not hold the
// lease, and an offline end is retried from any tab of the profile.
func HandleChatLoginEnd(d Deps, req proto.ChatLoginEndRequest) proto.BaseResponse {
	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}
	if _, err := keychain.EndChatLogin(d.Store, req.AccountID, req.Generation); err != nil {
		if errors.Is(err, keychain.ErrChatLoginStale) {
			return proto.BaseResponse{Error: "chat login is committing", ErrorCode: "chat_session_superseded"}
		}
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "chat login end failed")
	}
	return proto.BaseResponse{Success: true, Data: struct {
		Settled bool `json:"settled"`
	}{true}}
}
