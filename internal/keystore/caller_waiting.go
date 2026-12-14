package keystore

import (
	"context"

	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// callerLeft reports whether the caller of a request has stopped waiting for
// its answer (lv173). The local RPC server ends ctx when the client closes the
// connection (the owner proxy's timeout, the App's aborted fetch) and at the
// request's write deadline, after which no answer can be delivered. A request
// can wait a long time for requestMu or for a keyring read in its admission
// (lv102 Part E: an unanswered keyring prompt); one whose caller has been
// told it failed must not change state afterwards. A nil ctx (the Native
// Messaging stdio loop, which has no such signal) never counts as left.
func callerLeft(ctx context.Context) bool {
	return ctx != nil && ctx.Err() != nil
}

// callerGone is the refusal of a request whose caller left before it was
// admitted. It is never delivered (the connection is closed or past its
// write deadline), so it reuses the generic code and names nothing from the
// request.
func callerGone() proto.BaseResponse {
	return errs.CodeResponse(errs.ErrCodeInternal, "the caller stopped waiting; the request was not run")
}
