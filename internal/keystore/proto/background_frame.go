package proto

import (
	"bytes"
	"encoding/json"
)

// BackgroundFrame reads the optional top-level envelope field background
// (lv197): true when the sender says no user action caused the frame (an
// alarm, a startup task, a periodic refresh). Keeper raises no keyring
// unlock prompt for such a frame; it runs like any other when the keyring is
// unlocked.
//
// Only the JSON literal true at the top level marks a frame. A missing
// field, false, null, a string, a number, a value inside payload or a frame
// that does not parse is an ordinary frame, handled as before the field
// existed, so a wrong value can only keep a prompt, never take one from a
// user's own action. Keepers before the 0.0.62 bundle ignore the field.
func BackgroundFrame(msg []byte) bool {
	// Only the field is decoded, so the payload is not copied.
	var envelope struct {
		Background json.RawMessage `json:"background"`
	}
	if json.Unmarshal(msg, &envelope) != nil {
		return false
	}
	return bytes.Equal(envelope.Background, []byte("true"))
}
