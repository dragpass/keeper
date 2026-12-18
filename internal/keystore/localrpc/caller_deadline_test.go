package localrpc

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/dragpass/keeper/internal/keystore/keychain"
)

// steppedClock is the owner App's clock in the caller deadline tests: it
// moves only when the test advances it. armRead returns a channel closed by
// the next read, the barrier that an entry has read the frame's deadline.
type steppedClock struct {
	mu    sync.Mutex
	now   time.Time
	armed chan struct{}
}

func newSteppedClock() *steppedClock { return &steppedClock{now: time.Now()} }

func (c *steppedClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.armed != nil {
		close(c.armed)
		c.armed = nil
	}
	return c.now
}

func (c *steppedClock) peek() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *steppedClock) armRead() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.armed = make(chan struct{})
	return c.armed
}

func (c *steppedClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// deadlineFrame is a reset_device_identity frame whose caller gives up at
// deadline (a raw JSON value, so tests can send unusable ones too).
func deadlineFrame(id, deadline string) []byte {
	return []byte(fmt.Sprintf(`{"action":"reset_device_identity","request_id":%q,"deadline_unix_ms":%s,"payload":{}}`, id, deadline))
}

func unixMillis(t time.Time) string { return fmt.Sprint(t.UnixMilli()) }

// newDeadlineOwner is a held owner on a stepped clock holding a session code
// a reset_device_identity that runs would delete.
func newDeadlineOwner(t *testing.T) (*heldOwner, *steppedClock) {
	t.Helper()
	clock := newSteppedClock()
	owner := newHeldOwnerWith(t, "", 0, clock.Now)
	if err := keychain.SaveSessionCode(owner.store, "SESSION-CODE"); err != nil {
		t.Fatal(err)
	}
	owner.store.writes.Store(0)
	return owner, clock
}

// assertResetDidNotRun checks that a reset frame was refused at admission and
// changed nothing.
func assertResetDidNotRun(t *testing.T, owner *heldOwner) {
	t.Helper()
	if code, err := keychain.GetSessionCode(owner.store); err != nil || code != "SESSION-CODE" {
		t.Fatalf("a reset admitted after its caller's deadline ran: session code err=%v, writes=%d", err, owner.store.writes.Load())
	}
	if n := owner.store.writes.Load(); n != 0 {
		t.Fatalf("a refused request wrote to the keychain %d time(s)", n)
	}
	// The deadline refusal is the caller-gone answer, so it logs through the
	// same line and fields as lv173's (lv192), and names no request detail.
	if !owner.logs.Contains("action refused before dispatch: reset_device_identity code=internal_error reason=caller_gone") {
		t.Fatalf("no caller-gone refusal line: %v", owner.logs.Messages())
	}
}

func assertResetRan(t *testing.T, owner *heldOwner) {
	t.Helper()
	if _, err := keychain.GetSessionCode(owner.store); err == nil {
		t.Fatalf("a reset whose caller still waited did not run: %v", owner.logs.Messages())
	}
}

// holdAndRun queues frame on the owner's stdio entry behind a held request,
// moves the clock by queued once the entry has read the frame's deadline,
// releases the hold and waits for the frame's answer.
func holdAndRun(t *testing.T, owner *heldOwner, clock *steppedClock, frame []byte, queued time.Duration) {
	t.Helper()
	first := owner.holdLock(t)
	read := clock.armRead()
	answered := make(chan struct{})
	go func() {
		owner.server.app.HandleRequest(frame)
		close(answered)
	}()
	// An entry that reads the frame's deadline reads the clock before it
	// waits for requestMu. One that does not (a Keeper before lv193) never
	// does; give it a bounded chance, then go on, so the controls run there
	// too.
	select {
	case <-read:
	case <-time.After(time.Second):
	}
	clock.advance(queued)
	close(owner.store.release)
	<-first
	select {
	case <-answered:
	case <-time.After(5 * time.Second):
		t.Fatal("the queued frame was never answered")
	}
}

// Gap 1 (lv180): the owner's own stdio loop ran a frame its caller had given
// up on when its turn came. With the caller's deadline in the frame, a frame
// admitted after it is refused and changes nothing.
func TestStdioFramePastItsCallerDeadlineDoesNotRun(t *testing.T) {
	owner, clock := newDeadlineOwner(t)
	frame := deadlineFrame("stale-reset", unixMillis(clock.peek().Add(5*time.Second)))
	first := owner.holdLock(t)
	answered := make(chan struct{})
	go func() {
		owner.server.app.HandleRequest(frame)
		close(answered)
	}()
	// Whether the entry reads the clock before or after this step, the
	// deadline has passed by the time the frame is admitted.
	clock.advance(6 * time.Second)
	close(owner.store.release)
	<-first
	<-answered
	assertResetDidNotRun(t, owner)
}

// Control: a frame without the field runs when its turn comes, however long
// it queued (today's behavior).
func TestStdioFrameWithoutDeadlineRunsAsToday(t *testing.T) {
	owner, clock := newDeadlineOwner(t)
	holdAndRun(t, owner, clock, []byte(`{"action":"reset_device_identity","request_id":"no-deadline","payload":{}}`), time.Hour)
	assertResetRan(t, owner)
}

// Control: a frame admitted before its caller's deadline runs.
func TestStdioFrameWithinItsCallerDeadlineRuns(t *testing.T) {
	owner, clock := newDeadlineOwner(t)
	holdAndRun(t, owner, clock, deadlineFrame("in-time", unixMillis(clock.peek().Add(5*time.Second))), 4*time.Second)
	assertResetRan(t, owner)
}

// A deadline further ahead than 120 s from when Keeper read the frame counts
// as 120 s: a value from a wrong clock cannot keep a frame admissible longer.
func TestStdioFarCallerDeadlineIsClampedTo120s(t *testing.T) {
	for _, tc := range []struct {
		name     string
		deadline func(now time.Time) string
		queued   time.Duration
		runs     bool
	}{
		{"one hour ahead, 119 s queued", func(now time.Time) string { return unixMillis(now.Add(time.Hour)) }, 119 * time.Second, true},
		{"one hour ahead, 120 s queued", func(now time.Time) string { return unixMillis(now.Add(time.Hour)) }, 120 * time.Second, false},
		{"int64 max, 121 s queued", func(time.Time) string { return "9223372036854775807" }, 121 * time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner, clock := newDeadlineOwner(t)
			holdAndRun(t, owner, clock, deadlineFrame("far", tc.deadline(clock.peek())), tc.queued)
			if tc.runs {
				assertResetRan(t, owner)
			} else {
				assertResetDidNotRun(t, owner)
			}
		})
	}
}

// A value Keeper cannot use as a deadline means "no deadline": the frame runs
// as it did before the field existed, never refused for a malformed value.
func TestUnusableCallerDeadlineMeansNoDeadline(t *testing.T) {
	for _, value := range []string{"0", "-5", "1.5", "1e3", `"1700000000000"`, `"abc"`, "null", "true", "{}", "[]", "99999999999999999999"} {
		t.Run(value, func(t *testing.T) {
			owner, clock := newDeadlineOwner(t)
			holdAndRun(t, owner, clock, deadlineFrame("unusable", value), time.Hour)
			assertResetRan(t, owner)
		})
	}
}

// A deadline at or just before the moment Keeper reads the frame (a sender
// whose clock stepped forward, or a frame read late) is refused at admission
// with the caller-gone answer, even with nothing ahead of it: fail closed.
func TestCallerDeadlineAlreadyPastIsRefusedAtAdmission(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset time.Duration
	}{
		{"one millisecond past", -time.Millisecond},
		{"exactly now", 0},
		{"one hour past", -time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner, clock := newDeadlineOwner(t)
			answer := owner.server.app.HandleRequest(deadlineFrame("past", unixMillis(clock.peek().Add(tc.offset))))
			if answer.Success || answer.ErrorCode != "internal_error" || answer.Error != "the caller stopped waiting; the request was not run" || answer.RequestID != "past" {
				t.Fatalf("answer %+v, want the caller-gone refusal", answer)
			}
			assertResetDidNotRun(t, owner)
		})
	}
}

// Control: the field is read only at the top level. Inside a payload it is
// not a deadline, and strictly decoded payloads still refuse it.
func TestDeadlineInsidePayloadIsNotACallerDeadline(t *testing.T) {
	owner, clock := newDeadlineOwner(t)
	holdAndRun(t, owner, clock, []byte(`{"action":"reset_device_identity","request_id":"in-payload","payload":{"deadline_unix_ms":1}}`), time.Hour)
	assertResetRan(t, owner)

	strict := owner.server.app.HandleRequest([]byte(`{"action":"group_display_prepare","request_id":"strict","payload":{"deadline_unix_ms":1}}`))
	if strict.Success || strict.ErrorCode != "validation_error" {
		t.Fatalf("a strict payload with the field: %+v, want validation_error", strict)
	}
}

// Gap 2 (lv180): a frame forwarded by a proxy that does not check the field
// (a 0.0.61 proxy) waits on requestMu at the owner; its caller's deadline
// passes before the proxy's own wait ends. The owner refuses it at admission.
func TestOwnerRefusesProxiedFrameAfterItsCallerDeadline(t *testing.T) {
	clock := newSteppedClock()
	owner := newHeldOwnerWith(t, "/v1/native-proxy/message", 0, clock.Now)
	if err := keychain.SaveSessionCode(owner.store, "SESSION-CODE"); err != nil {
		t.Fatal(err)
	}
	owner.store.writes.Store(0)
	_, _, proxy, err := acquireNativeOwnerAt(owner.server.host, owner.secret.NativeProxyKey(), time.Second)
	if err != nil || proxy == nil {
		t.Fatalf("acquire: %v", err)
	}

	frame := deadlineFrame("proxied-stale-reset", unixMillis(clock.peek().Add(3*time.Second)))
	first := owner.holdLock(t)
	answered := make(chan error, 1)
	go func() {
		_, err := proxy.Forward(frame)
		answered <- err
	}()
	// Whether the owner reads the frame's deadline before or after this step,
	// it has passed when the frame is admitted; the proxy's 10 s wait has not.
	clock.advance(4 * time.Second)
	close(owner.store.release)
	<-first
	if err := <-answered; err != nil {
		t.Fatalf("the proxy got no answer within its wait: %v", err)
	}
	select {
	case <-owner.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the proxied handler did not return")
	}
	assertResetDidNotRun(t, owner)
}

// Control: the frame's deadline never lengthens lv173's: a proxied frame
// with a far deadline whose proxy stopped waiting is still refused.
func TestCallerDeadlineDoesNotExtendTheProxyWait(t *testing.T) {
	prev := nativeProxyTimeout
	nativeProxyTimeout = 200 * time.Millisecond
	t.Cleanup(func() { nativeProxyTimeout = prev })

	clock := newSteppedClock()
	owner := newHeldOwnerWith(t, "/v1/native-proxy/message", 0, clock.Now)
	if err := keychain.SaveSessionCode(owner.store, "SESSION-CODE"); err != nil {
		t.Fatal(err)
	}
	owner.store.writes.Store(0)
	_, _, proxy, err := acquireNativeOwnerAt(owner.server.host, owner.secret.NativeProxyKey(), time.Second)
	if err != nil || proxy == nil {
		t.Fatalf("acquire: %v", err)
	}

	first := owner.holdLock(t)
	if _, err := proxy.Forward(deadlineFrame("far-proxied-reset", unixMillis(clock.peek().Add(time.Hour)))); err == nil {
		t.Fatal("the proxy got an answer while the owner was held")
	}
	owner.waitGone(t)
	owner.releaseAndSettle(t, first)
	assertResetDidNotRun(t, owner)
}
