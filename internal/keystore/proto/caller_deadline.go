package proto

import (
	"encoding/json"
	"strconv"
	"time"
)

// MaxCallerDeadline caps how far ahead a frame's deadline can be, counted
// from when Keeper read the frame: above the longest caller wait (the MCP
// server's 75 s for credential_exec_request), so a deadline from a wrong
// clock cannot keep a frame admissible longer than any real caller waits.
const MaxCallerDeadline = 120 * time.Second

// CallerDeadline reads the optional top-level envelope field
// deadline_unix_ms: the Unix time in milliseconds after which the sender no
// longer waits for the answer (lv193). It returns that moment on the timeline
// of now, the reader's clock when it read the frame, so a reader using
// time.Now compares it monotonically afterwards.
//
// Only a positive JSON integer is a deadline. A frame without a usable value
// (missing, null, zero, negative, fractional, exponent, string, out of range)
// has no deadline (ok is false) and is handled as before the field existed;
// Keepers before the 0.0.62 bundle ignore the field. A deadline at or before
// now is returned as is: the frame is refused at admission (fail closed).
func CallerDeadline(msg []byte, now time.Time) (deadline time.Time, ok bool) {
	// Only the field is decoded, so the payload is not copied.
	var envelope struct {
		DeadlineUnixMs json.RawMessage `json:"deadline_unix_ms"`
	}
	if json.Unmarshal(msg, &envelope) != nil {
		return time.Time{}, false
	}
	// Zero and negative values are no deadline rather than one long past: a
	// sender that sets the field always sets a positive time.
	ms, err := strconv.ParseInt(string(envelope.DeadlineUnixMs), 10, 64)
	if err != nil || ms <= 0 {
		return time.Time{}, false
	}
	remaining := min(time.UnixMilli(ms).Sub(now), MaxCallerDeadline)
	return now.Add(remaining), true
}
