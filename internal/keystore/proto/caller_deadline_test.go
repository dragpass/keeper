package proto

import (
	"fmt"
	"testing"
	"time"
)

func TestCallerDeadline(t *testing.T) {
	// A reading with a monotonic clock, as time.Now gives in production.
	now := time.Now()
	ms := now.UnixMilli()
	for _, tc := range []struct {
		name      string
		frame     string
		ok        bool
		remaining time.Duration
	}{
		{"five seconds ahead", fmt.Sprintf(`{"action":"ping","deadline_unix_ms":%d}`, ms+5000), true, time.UnixMilli(ms + 5000).Sub(now)},
		{"field before action", fmt.Sprintf(`{"deadline_unix_ms":%d,"action":"ping"}`, ms+5000), true, time.UnixMilli(ms + 5000).Sub(now)},
		{"past", fmt.Sprintf(`{"action":"ping","deadline_unix_ms":%d}`, ms-1), true, time.UnixMilli(ms - 1).Sub(now)},
		{"one hour ahead is capped", fmt.Sprintf(`{"action":"ping","deadline_unix_ms":%d}`, ms+3600000), true, MaxCallerDeadline},
		{"int64 max is capped", `{"action":"ping","deadline_unix_ms":9223372036854775807}`, true, MaxCallerDeadline},
		{"missing", `{"action":"ping"}`, false, 0},
		{"null", `{"action":"ping","deadline_unix_ms":null}`, false, 0},
		{"zero", `{"action":"ping","deadline_unix_ms":0}`, false, 0},
		{"negative", `{"action":"ping","deadline_unix_ms":-5}`, false, 0},
		{"fraction", `{"action":"ping","deadline_unix_ms":1.5}`, false, 0},
		{"exponent", `{"action":"ping","deadline_unix_ms":1e3}`, false, 0},
		{"string", fmt.Sprintf(`{"action":"ping","deadline_unix_ms":"%d"}`, ms+5000), false, 0},
		{"out of range", `{"action":"ping","deadline_unix_ms":99999999999999999999}`, false, 0},
		{"inside payload only", fmt.Sprintf(`{"action":"ping","payload":{"deadline_unix_ms":%d}}`, ms+5000), false, 0},
		{"not JSON", `{"action":`, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deadline, ok := CallerDeadline([]byte(tc.frame), now)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v", ok, tc.ok)
			}
			if !ok {
				if !deadline.IsZero() {
					t.Fatalf("deadline %v without ok", deadline)
				}
				return
			}
			if got := deadline.Sub(now); got != tc.remaining {
				t.Fatalf("remaining %v, want %v", got, tc.remaining)
			}
		})
	}
}
