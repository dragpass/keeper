// actions_operator.go — Wire-protocol Action* constants of the recovery key
// proof for operator ceremonies (docs/protocol.md, "Operator recovery proof").

package proto

const (
	// OperatorRecoveryProofOpen checks one server-signed request and keeps it
	// in memory for `dragpass-keeper operator recovery-key`, where the RK24 is
	// typed. OperatorRecoveryProofResult reports its state and hands the proof
	// out once. Neither takes or returns the RK24, and neither writes.
	ActionOperatorRecoveryProofOpen   = "operator_recovery_proof_open"
	ActionOperatorRecoveryProofResult = "operator_recovery_proof_result"
)
