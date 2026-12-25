package secretservice

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"
)

func waitPrompted(t *testing.T, bus *fakeBus) {
	t.Helper()
	select {
	case <-bus.prompted:
	case <-time.After(5 * time.Second):
		t.Fatal("the unlock prompt was never raised")
	}
}

// waitFor polls cond with a short pause; it only waits for the client's own
// goroutine to finish bookkeeping, never orders actors.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func ensureWithin(c *Client, d time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return c.EnsureUnlocked(ctx)
}

// Step 1: a prompt nobody answers ends the caller's wait at its deadline
// with ErrLocked. The client never dismisses a shown prompt (R4: Dismiss on
// a shown unlock prompt aborts gnome-keyring-daemon 46.1); the Bus interface
// has no Dismiss at all. The subscription stays until the prompt completes,
// then it is removed.
func TestUnansweredPromptEndsTheWaitAtTheCallerDeadline(t *testing.T) {
	bus := newFakeBus()
	bus.setLocked(true)
	c := New(bus, time.Second)

	if err := ensureWithin(c, 50*time.Millisecond); !errors.Is(err, ErrLocked) {
		t.Fatalf("EnsureUnlocked with nobody answering: %v, want ErrLocked", err)
	}
	if n := bus.count("Prompt"); n != 1 {
		t.Fatalf("Prompt called %d times, want 1", n)
	}
	if _, ok := reflect.TypeFor[Bus]().MethodByName("Dismiss"); ok {
		t.Fatal("the Bus interface can dismiss a prompt")
	}
	if bus.openWatches() != 1 {
		t.Fatalf("open prompt subscriptions while the prompt is up: %d, want 1", bus.openWatches())
	}
	bus.complete(fakePrompt, true)
	waitFor(t, "the subscription to be removed", func() bool { return bus.openWatches() == 0 })
}

// Step 2: an answer that arrives after the caller gave up runs no item
// operation in the unlocker, and a retry after it finds the collection
// unlocked without raising another prompt.
func TestLateAnswerRunsNoItemOperation(t *testing.T) {
	bus := newFakeBus()
	bus.setLocked(true)
	c := New(bus, time.Second)

	if err := ensureWithin(c, 50*time.Millisecond); !errors.Is(err, ErrLocked) {
		t.Fatalf("EnsureUnlocked: %v, want ErrLocked", err)
	}
	bus.complete(fakePrompt, false)
	waitFor(t, "the flight to end", func() bool { return bus.openWatches() == 0 })
	for _, op := range bus.opsSnapshot() {
		switch op {
		case "SearchItems", "GetSecret", "CreateItem", "DeleteItem", "OpenSession":
			t.Fatalf("item operation %s ran after the caller gave up: %v", op, bus.opsSnapshot())
		}
	}
	if err := ensureWithin(c, time.Second); err != nil {
		t.Fatalf("retry after the late answer: %v", err)
	}
	if err := c.Set("svc", "acct", "v"); err != nil {
		t.Fatalf("write after the late answer: %v", err)
	}
	if p := bus.count("Prompt"); p != 1 {
		t.Fatalf("Prompt=%d, want the one answered prompt", p)
	}
}

// B1(a): the daemon dies while its prompt is up and is started again. The
// prompt's Completed never comes; the flight ends when the service's owner
// changes, so the next caller raises a new prompt instead of joining a dead
// one. Nothing is dismissed.
func TestFlightEndsWhenTheSecretServiceOwnerChanges(t *testing.T) {
	bus := newFakeBus()
	bus.setLocked(true)
	c := New(bus, time.Second)
	c.pollInterval = time.Millisecond

	first := make(chan error, 1)
	go func() { first <- ensureWithin(c, 5*time.Second) }()
	waitPrompted(t, bus)
	bus.setOwner(":1.99")
	select {
	case err := <-first:
		if !errors.Is(err, ErrLocked) {
			t.Fatalf("waiter after the daemon restarted: %v, want ErrLocked", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the flight kept waiting on a prompt of a daemon that is gone")
	}
	waitFor(t, "the subscription to be removed", func() bool { return bus.openWatches() == 0 })

	second := make(chan error, 1)
	go func() { second <- ensureWithin(c, 5*time.Second) }()
	waitPrompted(t, bus)
	bus.complete(fakePrompt, false)
	if err := <-second; err != nil {
		t.Fatalf("new prompt answered: %v", err)
	}
	if p := bus.count("Prompt"); p != 2 {
		t.Fatalf("Prompt=%d, want a new prompt after the restart", p)
	}
}

// B1: a collection unlocked by other means (the user unlocked it elsewhere)
// ends the flight and its waiters succeed, without a Completed signal.
func TestFlightEndsWhenTheCollectionIsUnlockedElsewhere(t *testing.T) {
	bus := newFakeBus()
	bus.setLocked(true)
	c := New(bus, time.Second)
	c.pollInterval = time.Millisecond

	result := make(chan error, 1)
	go func() { result <- ensureWithin(c, 5*time.Second) }()
	waitPrompted(t, bus)
	bus.setLocked(false)
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("waiter after the collection was unlocked elsewhere: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the flight did not notice the collection was unlocked")
	}
	waitFor(t, "the subscription to be removed", func() bool { return bus.openWatches() == 0 })
}

// B1(b): the signal subscription ends (the bus connection closed). The flight
// ends with ErrLocked and removes its subscription.
func TestFlightEndsWhenPromptSignalsStop(t *testing.T) {
	bus := newFakeBus()
	bus.setLocked(true)
	c := New(bus, time.Second)

	result := make(chan error, 1)
	go func() { result <- ensureWithin(c, 5*time.Second) }()
	waitPrompted(t, bus)
	bus.endWatches()
	select {
	case err := <-result:
		if !errors.Is(err, ErrLocked) {
			t.Fatalf("waiter after the signals stopped: %v, want ErrLocked", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the flight kept waiting after its signal channel closed")
	}
	waitFor(t, "stop to run", func() bool {
		bus.mu.Lock()
		defer bus.mu.Unlock()
		return bus.unwatched == bus.watches
	})
}

// N1: a Secret Service that cannot be asked (absent, or a failing call) is
// not "locked": EnsureUnlocked returns nil and raises nothing, so actions that
// touch no item still run, and item calls fail on their own.
func TestEnsureUnlockedPassesWhenTheServiceCannotBeAsked(t *testing.T) {
	bus := newFakeBus()
	bus.stateErr = errors.New("org.freedesktop.DBus.Error.ServiceUnknown")
	c := New(bus, time.Second)
	if err := ensureWithin(c, time.Second); err != nil {
		t.Fatalf("EnsureUnlocked without a Secret Service: %v, want nil", err)
	}
	if u, p := bus.count("Unlock"), bus.count("Prompt"); u+p != 0 {
		t.Fatalf("Unlock=%d Prompt=%d without a Secret Service", u, p)
	}
	if _, err := c.Get("svc", "acct"); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("Get without a Secret Service: %v, want a failure that is not ErrNotFound", err)
	}
}

// N2: a caller that can no longer wait does not raise a prompt.
func TestNoPromptWhenTheCallerCannotWait(t *testing.T) {
	bus := newFakeBus()
	bus.setLocked(true)
	c := New(bus, time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.EnsureUnlocked(ctx); !errors.Is(err, ErrLocked) {
		t.Fatalf("EnsureUnlocked with no time left: %v, want ErrLocked", err)
	}
	c.mu.Lock()
	started := c.flight != nil
	c.mu.Unlock()
	if started {
		t.Fatal("a caller with no time left started an unlock (a prompt)")
	}
}

// lv197: a caller with no time left still learns that the collection is
// unlocked. The state is read before the caller's time is looked at, so a
// frame the user did not cause runs on an unlocked keyring; checking the
// time first would refuse every such frame forever.
func TestEndedContextOnAnUnlockedCollectionIsAdmitted(t *testing.T) {
	bus := newFakeBus()
	c := New(bus, time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.EnsureUnlocked(ctx); err != nil {
		t.Fatalf("EnsureUnlocked with no time left on an unlocked collection: %v, want nil", err)
	}
	if u, p := bus.count("Unlock"), bus.count("Prompt"); u+p != 0 {
		t.Fatalf("unlocked collection: Unlock=%d Prompt=%d, want none", u, p)
	}
}

// lv197: a caller with no time left joins no unlock already in progress and
// leaves it as it is: the caller that raised the prompt keeps waiting on it.
func TestEndedContextDoesNotJoinAnUnlockInProgress(t *testing.T) {
	bus := newFakeBus()
	bus.setLocked(true)
	c := New(bus, time.Second)
	waiting := make(chan error, 1)
	go func() { waiting <- ensureWithin(c, 5*time.Second) }()
	deadline := time.Now().Add(5 * time.Second)
	for bus.count("Unlock") == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the first caller never started an unlock")
		}
		time.Sleep(time.Millisecond)
	}
	unlocks := bus.count("Unlock")

	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.EnsureUnlocked(ended); !errors.Is(err, ErrLocked) {
		t.Fatalf("EnsureUnlocked with no time left beside a prompt: %v, want ErrLocked", err)
	}
	if got := bus.count("Unlock"); got != unlocks {
		t.Fatalf("Unlock calls = %d after the ended caller, want %d (no new prompt)", got, unlocks)
	}
	select {
	case err := <-waiting:
		t.Fatalf("the waiting caller's unlock ended (%v) because another caller had no time", err)
	default:
	}
}

// Step 3: a Completed signal for another prompt does not end the wait.
func TestForeignPromptSignalDoesNotEndTheWait(t *testing.T) {
	bus := newFakeBus()
	bus.setLocked(true)
	c := New(bus, time.Second)

	result := make(chan error, 1)
	go func() { result <- ensureWithin(c, 5*time.Second) }()
	waitPrompted(t, bus)
	bus.complete("/org/freedesktop/secrets/prompt/someone-else", false)
	select {
	case err := <-result:
		t.Fatalf("another prompt's Completed ended the wait: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	bus.complete(fakePrompt, false)
	if err := <-result; err != nil {
		t.Fatalf("after its own prompt completed: %v", err)
	}
}

// Step 4: concurrent waiters share one prompt and its one result; a caller
// that arrives after earlier ones gave up joins the same prompt instead of
// raising another (the Q8 fallback: the prompt stays up, single flight).
func TestConcurrentUnlocksShareOnePrompt(t *testing.T) {
	bus := newFakeBus()
	bus.setLocked(true)
	c := New(bus, time.Second)

	if err := ensureWithin(c, 20*time.Millisecond); !errors.Is(err, ErrLocked) {
		t.Fatalf("first caller: %v, want ErrLocked", err)
	}
	const n = 3
	start := make(chan struct{})
	results := make(chan error, n)
	var armed sync.WaitGroup
	armed.Add(n)
	for range n {
		go func() {
			armed.Done()
			<-start
			results <- ensureWithin(c, 5*time.Second)
		}()
	}
	armed.Wait()
	close(start)
	waitFor(t, "the waiters to join", func() bool { return bus.count("Locked") >= 1+n })
	bus.complete(fakePrompt, false)
	for range n {
		if err := <-results; err != nil {
			t.Fatalf("waiter: %v", err)
		}
	}
	if p, u := bus.count("Prompt"), bus.count("Unlock"); p != 1 || u != 1 {
		t.Fatalf("Prompt=%d Unlock=%d, want one prompt for every waiter", p, u)
	}
}

// lv224: a cancel is the person's answer. For a short rest after it the
// client raises no prompt: the calls that follow (frames already sent, the
// next steps of the same action) fail locked at once. After the rest a
// call prompts again.
func TestCancelledPromptRestsThenTheNextCallPromptsAgain(t *testing.T) {
	bus := newFakeBus()
	bus.setLocked(true)
	c := New(bus, time.Second)
	clock := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	c.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}
	advance := func(d time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		clock = clock.Add(d)
	}

	result := make(chan error, 1)
	go func() { result <- ensureWithin(c, 5*time.Second) }()
	waitPrompted(t, bus)
	bus.complete(fakePrompt, true)
	if err := <-result; !errors.Is(err, ErrLocked) {
		t.Fatalf("cancelled prompt: %v, want ErrLocked", err)
	}
	waitFor(t, "the cancelled unlock to end", func() bool { return bus.openWatches() == 0 })
	unlocks, prompts := bus.count("Unlock"), bus.count("Prompt")

	// Within the rest: locked at once, nothing asked of the bus.
	for _, wait := range []time.Duration{0, time.Second, RestAfterCancel - time.Millisecond} {
		advance(wait)
		start := time.Now()
		if err := ensureWithin(c, 5*time.Second); !errors.Is(err, ErrLocked) {
			t.Fatalf("call during the rest: %v, want ErrLocked", err)
		}
		if time.Since(start) > time.Second {
			t.Fatal("a call during the rest waited")
		}
		advance(-wait)
	}
	if bus.count("Unlock") != unlocks || bus.count("Prompt") != prompts {
		t.Fatalf("a call during the rest asked the bus: Unlock %d -> %d, Prompt %d -> %d",
			unlocks, bus.count("Unlock"), prompts, bus.count("Prompt"))
	}

	// After the rest: a prompt again.
	advance(RestAfterCancel)
	go func() { result <- ensureWithin(c, 5*time.Second) }()
	waitPrompted(t, bus)
	bus.complete(fakePrompt, false)
	if err := <-result; err != nil {
		t.Fatalf("prompt after the rest answered: %v", err)
	}
}

// Only a cancel rests. A prompt nobody answered is still shown: the next
// call joins it, as before.
func TestUnansweredPromptStartsNoRest(t *testing.T) {
	bus := newFakeBus()
	bus.setLocked(true)
	c := New(bus, time.Second)

	if err := ensureWithin(c, 50*time.Millisecond); !errors.Is(err, ErrLocked) {
		t.Fatalf("unanswered prompt: %v, want ErrLocked", err)
	}
	// The second caller's wait ends at its own deadline with the prompt
	// still shown: it joined the unlock in progress and was not refused at
	// once, which is what a rest would have done.
	start := time.Now()
	if err := ensureWithin(c, 200*time.Millisecond); !errors.Is(err, ErrLocked) {
		t.Fatalf("second caller on the shown prompt: %v, want ErrLocked", err)
	}
	if waited := time.Since(start); waited < 150*time.Millisecond {
		t.Fatalf("the second caller was refused after %v: it did not wait on the shown prompt", waited)
	}
	result := make(chan error, 1)
	go func() { result <- ensureWithin(c, 5*time.Second) }()
	waitFor(t, "the third caller to ask for the collection's state", func() bool { return bus.count("Locked") >= 3 })
	time.Sleep(20 * time.Millisecond)
	bus.complete(fakePrompt, false)
	if err := <-result; err != nil {
		t.Fatalf("the caller that joined the shown prompt: %v", err)
	}
	if got := bus.count("Prompt"); got != 1 {
		t.Fatalf("Prompt calls = %d, want the one prompt all three waited for", got)
	}
}

// Callers that arrive just as a cancelled unlock ends: none of them may
// start a second one. A caller that looked for the rest before the cancel
// was noted and reached the unlock after it used to raise a second prompt.
// The window is a few instructions wide: the race detector's scheduling
// finds it (it failed in about 1 of 60 rounds there before the fix), a
// plain run almost never does.
func TestNoCallerStartsAnUnlockRightAfterACancel(t *testing.T) {
	const rounds, callers = 3000, 16
	for round := 0; round < rounds; round++ {
		bus := newFakeBus()
		bus.setLocked(true)
		c := New(bus, time.Second)
		first := make(chan error, 1)
		go func() { first <- ensureWithin(c, 5*time.Second) }()
		waitPrompted(t, bus)

		start := make(chan struct{})
		var wg sync.WaitGroup
		for k := 0; k < callers; k++ {
			wg.Add(1)
			go func(k int) {
				defer wg.Done()
				<-start
				// Spread the callers over the moment the cancel lands.
				for spin := 0; spin < (k+round%7)*25; spin++ {
				}
				_ = ensureWithin(c, 30*time.Millisecond)
			}(k)
		}
		close(start)
		bus.complete(fakePrompt, true)
		<-first
		wg.Wait()
		prompts := bus.count("Prompt")
		// Ends a second unlock, if one was started, so its goroutine exits.
		bus.complete(fakePrompt, false)
		if prompts != 1 {
			t.Fatalf("round %d: Prompt called %d times: a caller started an unlock within the rest", round, prompts)
		}
	}
}

// During the rest a collection that is unlocked (by the person, elsewhere)
// is admitted: the rest only takes a prompt away.
func TestRestAdmitsAnUnlockedCollection(t *testing.T) {
	bus := newFakeBus()
	bus.setLocked(true)
	c := New(bus, time.Second)

	result := make(chan error, 1)
	go func() { result <- ensureWithin(c, 5*time.Second) }()
	waitPrompted(t, bus)
	bus.complete(fakePrompt, true)
	if err := <-result; !errors.Is(err, ErrLocked) {
		t.Fatalf("cancelled prompt: %v, want ErrLocked", err)
	}
	bus.setLocked(false)
	if err := ensureWithin(c, time.Second); err != nil {
		t.Fatalf("unlocked collection during the rest: %v", err)
	}
}

// Step 5: inside Keeper's locks the item path never prompts: a locked
// collection fails Get, Set and Delete at once with ErrLocked, with no
// Unlock or Prompt call; a method that answers with a prompt path fails the
// same way and the prompt is neither shown nor dismissed.
func TestItemPathNeverPrompts(t *testing.T) {
	bus := newFakeBus()
	bus.setLocked(true)
	c := New(bus, time.Second)

	if _, err := c.Get("svc", "acct"); !errors.Is(err, ErrLocked) {
		t.Errorf("Get on a locked collection: %v, want ErrLocked", err)
	}
	if err := c.Set("svc", "acct", "v"); !errors.Is(err, ErrLocked) {
		t.Errorf("Set on a locked collection: %v, want ErrLocked", err)
	}
	if err := c.Delete("svc", "acct"); !errors.Is(err, ErrLocked) {
		t.Errorf("Delete on a locked collection: %v, want ErrLocked", err)
	}
	if u, p := bus.count("Unlock"), bus.count("Prompt"); u != 0 || p != 0 {
		t.Fatalf("item path on a locked collection: Unlock=%d Prompt=%d, want none", u, p)
	}

	bus.setLocked(false)
	if err := c.Set("svc", "acct", "v"); err != nil {
		t.Fatal(err)
	}
	bus.mu.Lock()
	bus.createPrompt = true
	bus.mu.Unlock()
	if err := c.Set("svc", "acct", "w"); !errors.Is(err, ErrLocked) {
		t.Errorf("Set answered with a prompt path: %v, want ErrLocked", err)
	}
	if err := c.Delete("svc", "acct"); !errors.Is(err, ErrLocked) {
		t.Errorf("Delete answered with a prompt path: %v, want ErrLocked", err)
	}
	if p := bus.count("Prompt"); p != 0 {
		t.Fatalf("a prompt path from an item method was shown: Prompt=%d", p)
	}
	if v, err := c.Get("svc", "acct"); err != nil || v != "v" {
		t.Fatalf("item after refused writes: %q, %v", v, err)
	}
}

// A collection locked between the Locked check and the search makes an empty
// search "locked", never "not found".
func TestEmptySearchOnARelockedCollectionIsLockedNotAbsent(t *testing.T) {
	bus := newFakeBus()
	bus.relockOnSearch = true
	c := New(bus, time.Second)
	if _, err := c.Get("svc", "acct"); !errors.Is(err, ErrLocked) || errors.Is(err, ErrNotFound) {
		t.Fatalf("Get on a collection relocked during the search: %v, want ErrLocked", err)
	}
	bus.relockOnSearch = false
	bus.setLocked(false)
	if _, err := c.Get("svc", "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get of a missing item on an unlocked collection: %v, want ErrNotFound", err)
	}
}

// Q3: every method call has its own deadline. A write or delete abandoned at
// its deadline is ErrOutcomeUnknown (the daemon may still apply it); a read
// abandoned at its deadline is an error that is neither absence nor success.
func TestAbandonedCallsAreNeverAbsence(t *testing.T) {
	for _, op := range []string{"CreateItem", "DeleteItem", "SearchItems", "Locked"} {
		t.Run(op, func(t *testing.T) {
			bus := newFakeBus()
			c := New(bus, 20*time.Millisecond)
			if err := c.Set("svc", "acct", "v"); err != nil {
				t.Fatal(err)
			}
			bus.block[op] = true
			var err error
			switch op {
			case "CreateItem":
				err = c.Set("svc", "acct", "w")
				if !errors.Is(err, ErrOutcomeUnknown) {
					t.Fatalf("abandoned CreateItem: %v, want ErrOutcomeUnknown", err)
				}
			case "DeleteItem":
				err = c.Delete("svc", "acct")
				if !errors.Is(err, ErrOutcomeUnknown) {
					t.Fatalf("abandoned DeleteItem: %v, want ErrOutcomeUnknown", err)
				}
			default:
				_, err = c.Get("svc", "acct")
				if err == nil || errors.Is(err, ErrNotFound) {
					t.Fatalf("abandoned %s on Get: %v, want a failure that is not ErrNotFound", op, err)
				}
			}
		})
	}
}

// Items keep go-keyring v0.2.6's shape, so items written by v0.0.60 stay
// readable and the reverse: attributes username and service, the label
// "Password for '<user>' on '<service>'", content type
// "text/plain; charset=utf8", the raw value.
func TestItemsKeepTheGoKeyringShape(t *testing.T) {
	bus := newFakeBus()
	c := New(bus, time.Second)
	if err := c.Set("com.dragpass.keeper", "acct", "value"); err != nil {
		t.Fatal(err)
	}
	if len(bus.items) != 1 {
		t.Fatalf("items: %d", len(bus.items))
	}
	for _, item := range bus.items {
		want := fakeItem{
			label:       "Password for 'acct' on 'com.dragpass.keeper'",
			attributes:  map[string]string{"username": "acct", "service": "com.dragpass.keeper"},
			contentType: "text/plain; charset=utf8",
			value:       []byte("value"),
		}
		if !reflect.DeepEqual(item, want) {
			t.Fatalf("stored item %+v, want %+v", item, want)
		}
	}
	if err := c.Set("com.dragpass.keeper", "acct", "value2"); err != nil {
		t.Fatal(err)
	}
	if v, err := c.Get("com.dragpass.keeper", "acct"); err != nil || v != "value2" || len(bus.items) != 1 {
		t.Fatalf("overwrite: %q, %v, items=%d", v, err, len(bus.items))
	}
	if err := c.Delete("com.dragpass.keeper", "acct"); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete("com.dragpass.keeper", "acct"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v, want ErrNotFound", err)
	}
	if !slices.Contains(bus.opsSnapshot(), "CloseSession") {
		t.Fatal("the plain session was never closed")
	}
}

// An unlocked collection needs no prompt: EnsureUnlocked answers after one
// property read.
func TestUnlockedCollectionNeedsNoPrompt(t *testing.T) {
	bus := newFakeBus()
	c := New(bus, time.Second)
	if err := ensureWithin(c, time.Second); err != nil {
		t.Fatal(err)
	}
	if u, p, w := bus.count("Unlock"), bus.count("Prompt"), bus.count("WatchPrompts"); u+p+w != 0 {
		t.Fatalf("unlocked collection: Unlock=%d Prompt=%d WatchPrompts=%d", u, p, w)
	}
}
