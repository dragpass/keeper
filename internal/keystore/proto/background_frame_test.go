package proto

import "testing"

// Only the top-level JSON literal true marks a frame as one the user did not
// cause. Everything else is an ordinary frame, as before the field existed,
// so a malformed or misplaced value can never take a prompt away from a
// user's own action.
func TestBackgroundFrame(t *testing.T) {
	for frame, want := range map[string]bool{
		`{"action":"device_account_status","background":true}`:              true,
		`{"background":true,"action":"device_account_status","payload":{}}`: true,
		`{"action":"device_account_status"}`:                                false,
		`{"action":"device_account_status","background":false}`:             false,
		`{"action":"device_account_status","background":null}`:              false,
		`{"action":"device_account_status","background":"true"}`:            false,
		`{"action":"device_account_status","background":1}`:                 false,
		`{"action":"device_account_status","background":[true]}`:            false,
		`{"action":"device_account_status","payload":{"background":true}}`:  false,
		`{"action":"device_account_status","background":true`:               false,
		`not json`: false,
	} {
		if got := BackgroundFrame([]byte(frame)); got != want {
			t.Errorf("BackgroundFrame(%s) = %v, want %v", frame, got, want)
		}
	}
}
