package localrpc

import "github.com/dragpass/keeper/internal/keystore/proto"

// operatorRoutes carry the server's request for a recovery key proof to
// Keeper and the proof back. No request or answer has a field for the
// recovery key: it is typed into `dragpass-keeper operator recovery-key`.
var operatorRoutes = map[string]appRoute{
	"/v1/operator/recovery-proof/open": {
		action: proto.ActionOperatorRecoveryProofOpen,
		input:  func() any { return &proto.OperatorRecoveryProofOpenRequest{} },
	},
	"/v1/operator/recovery-proof/result": {
		action: proto.ActionOperatorRecoveryProofResult,
		input:  func() any { return &proto.OperatorRecoveryProofResultRequest{} },
	},
}
