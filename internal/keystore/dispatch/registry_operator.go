// registry_operator.go — operator ceremony action registrations.
//
// Mirrors proto/actions_operator.go. Both are the App's: it carries the
// server's request here and the proof back. The terminal command that answers
// a request uses no action (keystore.App.HandleOperatorCommand).

package dispatch

import (
	"github.com/dragpass/keeper/internal/keystore/handlers"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

func operatorActions() map[string]action {
	return map[string]action{
		proto.ActionOperatorRecoveryProofOpen:   wrap(handlers.HandleOperatorRecoveryProofOpen).appOnlyAction(),
		proto.ActionOperatorRecoveryProofResult: wrap(handlers.HandleOperatorRecoveryProofResult).appOnlyAction(),
	}
}
