// challenge_token.go — the forms of server-written text an account signing key
// may sign as it came.
//
// The server writes the challenge, and the account key also signs statements
// that other people verify. None of those statements is a token of this form
// (each has a "|", ".", ":" or newline), and none starts with a server request
// domain, so a signature over a challenge never counts as one.
// TestNoAccountStatementIsAChallenge holds every statement format to that.
//
// Contract: docs/protocol.md "An account's two keys".

package proto

import "strings"

const (
	challengeTokenMaxLength = 128
	serverRequestMaxLength  = 2048
)

// serverRequestPrefixes are the requests the server writes in full and the
// account confirms by signing them as they came. Only the server verifies
// these signatures, and no statement Keeper builds for the account key starts
// with one of these domains. A request of a new kind is added here before the
// server issues it; the writers are ariadne's operatorauth (console handoff)
// and orgipaccess (IP emergency request and execution, operator possession,
// emergency code confirmation).
var serverRequestPrefixes = []string{
	"dragpass.operatorhandoff|1|",
	"dragpass.orgipemergency|1|",
	"dragpass.orgipemergencyexec|1|",
	"dragpass.orgipoperator|1|",
	"dragpass.orgemergencycode|1|",
}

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

// ValidateChallengeOrServerRequest accepts a challenge token, or a server
// request: text that starts with one of serverRequestPrefixes, is at most
// 2048 bytes, and is printable ASCII with no space.
func ValidateChallengeOrServerRequest(text string) error {
	if ValidateChallengeToken(text) == nil {
		return nil
	}
	if err := requireString(text, "challenge_token"); err != nil {
		return err
	}
	if len(text) > serverRequestMaxLength {
		return newValidationError("challenge_token", "is too long for a server request")
	}
	listed := false
	for _, prefix := range serverRequestPrefixes {
		if strings.HasPrefix(text, prefix) {
			listed = true
			break
		}
	}
	if !listed {
		return newValidationError("challenge_token", "must be an opaque token or a server request of a listed kind")
	}
	for i := 0; i < len(text); i++ {
		if c := text[i]; c < 0x21 || c > 0x7e {
			return newValidationError("challenge_token", "must be printable ASCII with no space")
		}
	}
	return nil
}
