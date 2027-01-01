// challenge_token.go — the form of a challenge an account signing key may
// sign.
//
// The server writes the challenge, and the account key also signs statements
// that other people verify. None of those statements is a token of this form
// (each has a "|", ".", ":" or newline), so a signature over a challenge never
// counts as one. TestNoAccountStatementIsAChallengeToken holds every
// statement format to that.
//
// Contract: docs/protocol.md "An account's two keys".

package proto

const challengeTokenMaxLength = 128

// ValidateChallengeToken accepts 1 to 128 characters of [A-Za-z0-9_-].
func ValidateChallengeToken(token string) error {
	if err := requireString(token, "challenge_token"); err != nil {
		return err
	}
	if len(token) > challengeTokenMaxLength {
		return newValidationError("challenge_token", "is too long for a challenge")
	}
	for i := 0; i < len(token); i++ {
		switch c := token[i]; {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '-':
		default:
			return newValidationError("challenge_token", "must be an opaque token of letters, digits, '_' and '-'")
		}
	}
	return nil
}
