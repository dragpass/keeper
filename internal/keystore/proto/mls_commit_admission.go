package proto

import (
	"math"
	"strconv"
	"strings"
)

// MLSCommitAdmission is signed server-time evidence for an exact stored Commit.
// It is separate from roster metadata and never grants MLS membership authority.
type MLSCommitAdmission struct {
	AdmittedAt       int64  `json:"admitted_at"`
	ServerKeyVersion uint   `json:"server_key_version"`
	Signature        string `json:"signature"`
}

func MLSCommitAdmissionCanonical(conversationID string, epoch uint64, digest string, a MLSCommitAdmission) string {
	return strings.Join([]string{"dragpass.chat.commit.admission", "1", conversationID,
		strconv.FormatUint(epoch, 10), digest, strconv.FormatInt(a.AdmittedAt, 10),
		strconv.FormatUint(uint64(a.ServerKeyVersion), 10)}, "|")
}

func (a MLSCommitAdmission) Validate(field string) error {
	if a.AdmittedAt <= 0 {
		return newValidationError(field+".admitted_at", "must be positive")
	}
	if a.ServerKeyVersion < 1 || a.ServerKeyVersion > math.MaxUint32 {
		return newValidationError(field+".server_key_version", "must be a positive uint32")
	}
	_, err := requireBase64(a.Signature, field+".signature")
	return err
}
