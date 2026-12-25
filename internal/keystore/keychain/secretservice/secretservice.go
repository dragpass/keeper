// Package secretservice is Keeper's own client for the freedesktop Secret
// Service, used on Linux in place of go-keyring (lv175). It reads and writes
// the same items go-keyring v0.2.6 does, and splits what go-keyring does in
// one call into two steps that never mix:
//
//   - EnsureUnlocked is the only step that raises a prompt. It runs at a
//     request entry before any Keeper lock is taken, and a caller stops
//     waiting at its own deadline.
//   - Get, Set and Delete never prompt. They run inside Keeper's locks and
//     fail at once with ErrLocked when the collection is locked.
//
// An unlock prompt is never dismissed by Keeper: on GNOME Keyring 46.1,
// Prompt.Dismiss on a shown unlock prompt aborts gnome-keyring-daemon
// (assertion "!self->current" in perform_next_unlock; lv175 R4, observed 3
// of 3 times). So the Bus has no Dismiss. A prompt nobody answers stays up
// until the user answers or cancels it, or gnome-shell cancels it (screen
// lock); meanwhile every caller that finds the collection locked waits on
// that one prompt (single flight) instead of raising another. After a
// cancel no prompt is raised for RestAfterCancel (lv224). The flight
// also ends when the collection is found unlocked or the service's owner
// changed (the daemon died with its prompt, and a new one was started), so a
// lost Completed signal cannot leave every later caller waiting on it.
//
// The core is platform neutral and tested against a fake Bus; the D-Bus
// binding is dbus_linux.go.
package secretservice

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// NoPrompt is the object path a Secret Service method answers when it needs
// no prompt.
const NoPrompt = "/"

// CallTimeout is the deadline of every D-Bus method call (Q3). GNOME Keyring
// answers in milliseconds when the collection is unlocked; the limit only
// bounds a daemon that does not answer at all.
const CallTimeout = 5 * time.Second

// PollInterval is how often an unlock in progress re-reads the collection
// state and the service's owner.
const PollInterval = 2 * time.Second

var (
	// ErrLocked: the collection or item is locked, or an unlock was
	// cancelled, failed, or not answered before the caller's deadline. It
	// is never ErrNotFound.
	ErrLocked = errors.New("secret service: keyring locked")
	// ErrOutcomeUnknown: a write or delete was abandoned at its call
	// deadline; the daemon may still apply it.
	ErrOutcomeUnknown = errors.New("secret service: write outcome unknown")
	// ErrNotFound: no item matches, on an unlocked collection.
	ErrNotFound = errors.New("secret service: item not found")
	// ErrObjectLocked is what a Bus returns for the D-Bus error
	// org.freedesktop.Secret.Error.IsLocked.
	ErrObjectLocked = errors.New("secret service: object is locked")
)

// errPromptCancelled is the unlock whose prompt the person cancelled. It is
// ErrLocked to every caller; the client tells it apart to rest after it.
var errPromptCancelled = fmt.Errorf("%w: the unlock prompt was cancelled", ErrLocked)

// PromptCompleted is a Prompt.Completed signal.
type PromptCompleted struct {
	Path      string
	Dismissed bool
}

// NewItem is what CreateItem stores.
type NewItem struct {
	Label       string
	Attributes  map[string]string
	ContentType string
	Value       []byte
}

// Bus is the Secret Service as this package uses it. Object paths are
// strings. A method answering a prompt path returns it; NoPrompt otherwise.
type Bus interface {
	// ServiceOwner is the unique bus name owning org.freedesktop.secrets.
	ServiceOwner(ctx context.Context) (string, error)
	LoginCollection(ctx context.Context) (string, error)
	Locked(ctx context.Context, collection string) (bool, error)
	Unlock(ctx context.Context, collection string) (prompt string, err error)
	Prompt(ctx context.Context, prompt string) error
	// WatchPrompts subscribes to Prompt.Completed signals of every prompt;
	// stop removes the subscription and its match rule.
	WatchPrompts() (completed <-chan PromptCompleted, stop func(), err error)
	OpenSession(ctx context.Context) (string, error)
	CloseSession(ctx context.Context, session string) error
	SearchItems(ctx context.Context, collection string, attributes map[string]string) ([]string, error)
	GetSecret(ctx context.Context, item, session string) ([]byte, error)
	CreateItem(ctx context.Context, collection string, item NewItem, session string) (prompt string, err error)
	DeleteItem(ctx context.Context, item string) (prompt string, err error)
}

// RestAfterCancel is how long the client raises no unlock prompt after the
// person cancelled one (lv224). One action sends several requests that need
// the keyring, one after another, and each used to ask again: the next one
// 50 ms after the cancel, from a frame that was already sent. The rest
// covers what one action sends after a refusal (the frames in the pipe, a
// retry after the server's answer); it is short, so that what the person
// does next asks again.
const RestAfterCancel = 3 * time.Second

// Client is safe for concurrent use.
type Client struct {
	bus          Bus
	callTimeout  time.Duration
	pollInterval time.Duration
	now          func() time.Time

	mu     sync.Mutex
	flight *unlockFlight
	// cancelledAt is when an unlock last ended because its prompt was
	// cancelled; zero when none was.
	cancelledAt time.Time
}

// unlockFlight is the one unlock in progress. done closes when its prompt
// completed (err nil when unlocked) or could not be raised.
type unlockFlight struct {
	done chan struct{}
	err  error
}

// New returns a client whose every method call has callTimeout.
func New(bus Bus, callTimeout time.Duration) *Client {
	return &Client{bus: bus, callTimeout: callTimeout, pollInterval: PollInterval, now: time.Now}
}

func (c *Client) call() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), c.callTimeout)
}

// EnsureUnlocked returns nil once the login collection is unlocked. When it
// is locked it joins the unlock in progress, or starts one, and waits until
// that prompt completes or ctx ends (ErrLocked). Leaving early only stops
// this caller's wait: the unlock does nothing but unlock, so a late answer
// runs no item operation.
//
// Only a collection confirmed locked waits or fails. A Secret Service that
// cannot be asked (absent, or a failing call) returns nil: the item calls
// then fail on their own, and actions that touch no item run as before. A
// caller whose ctx already ended raises no prompt.
func (c *Client) EnsureUnlocked(ctx context.Context) error {
	collection, locked, err := c.collectionState()
	if err != nil || !locked {
		return nil
	}
	if ctx.Err() != nil {
		return fmt.Errorf("%w: no time left to wait for an unlock", ErrLocked)
	}
	f := c.joinFlight(collection)
	if f == nil {
		return fmt.Errorf("%w: the unlock prompt was cancelled a moment ago", ErrLocked)
	}
	select {
	case <-f.done:
		return f.err
	case <-ctx.Done():
		return fmt.Errorf("%w: the unlock prompt was not answered in time", ErrLocked)
	}
}

// restingAfterCancelLocked reports whether a prompt was cancelled within
// the last RestAfterCancel. c.mu is held. A clock that went backwards ends
// the rest.
func (c *Client) restingAfterCancelLocked() bool {
	if c.cancelledAt.IsZero() {
		return false
	}
	since := c.now().Sub(c.cancelledAt)
	return since >= 0 && since < RestAfterCancel
}

func (c *Client) collectionState() (string, bool, error) {
	ctx, cancel := c.call()
	defer cancel()
	collection, err := c.bus.LoginCollection(ctx)
	if err != nil {
		return "", false, fmt.Errorf("%w: login collection: %v", ErrLocked, err)
	}
	locked, err := c.bus.Locked(ctx, collection)
	if err != nil {
		return "", false, fmt.Errorf("%w: collection state: %v", ErrLocked, err)
	}
	return collection, locked, nil
}

// joinFlight returns the unlock in progress, starting one when there is
// none; nil during the rest after a cancel. The rest is looked at in the
// same hold of c.mu that finds no unlock in progress: the cancelled unlock
// ends and notes its time in one hold too, so no caller can slip between
// the two and start another (lv224).
func (c *Client) joinFlight(collection string) *unlockFlight {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.flight != nil {
		return c.flight
	}
	if c.restingAfterCancelLocked() {
		return nil
	}
	f := &unlockFlight{done: make(chan struct{})}
	c.flight = f
	go func() {
		err := c.unlock(collection)
		c.mu.Lock()
		c.flight = nil
		// Only the person's own no rests. A prompt that could not be
		// raised, or whose service went away, says nothing of the kind.
		if errors.Is(err, errPromptCancelled) {
			c.cancelledAt = c.now()
		}
		c.mu.Unlock()
		f.err = err
		close(f.done)
	}()
	return f
}

func (c *Client) serviceOwner() (string, error) {
	ctx, cancel := c.call()
	defer cancel()
	return c.bus.ServiceOwner(ctx)
}

// unlock raises the collection's unlock prompt and waits for its own
// Completed signal, never dismissing it (see the package comment). Every
// pollInterval it re-reads the service's owner and the collection: a new
// owner (the daemon was restarted and its prompt is gone) fails the flight,
// a collection unlocked by other means ends it successfully.
func (c *Client) unlock(collection string) error {
	owner, ownerErr := c.serviceOwner()
	// Subscribe first, so a Completed sent right after Prompt is not missed.
	completed, stop, err := c.bus.WatchPrompts()
	if err != nil {
		return fmt.Errorf("%w: watch prompts: %v", ErrLocked, err)
	}
	defer stop()
	ctx, cancel := c.call()
	prompt, err := c.bus.Unlock(ctx, collection)
	cancel()
	if err != nil {
		return fmt.Errorf("%w: unlock: %v", ErrLocked, err)
	}
	if prompt == NoPrompt {
		return nil
	}
	ctx, cancel = c.call()
	err = c.bus.Prompt(ctx, prompt)
	cancel()
	if err != nil {
		return fmt.Errorf("%w: prompt: %v", ErrLocked, err)
	}
	ticker := time.NewTicker(c.pollInterval)
	defer ticker.Stop()
	for {
		select {
		case signal, ok := <-completed:
			if !ok {
				return fmt.Errorf("%w: prompt signals ended", ErrLocked)
			}
			if signal.Path != prompt {
				continue
			}
			if signal.Dismissed {
				return errPromptCancelled
			}
			return nil
		case <-ticker.C:
			if ownerErr == nil {
				if now, err := c.serviceOwner(); err != nil || now != owner {
					return fmt.Errorf("%w: the Secret Service was restarted", ErrLocked)
				}
			}
			if _, locked, err := c.collectionState(); err == nil && !locked {
				return nil
			}
		}
	}
}

// unlockedCollection is the item path's first step: the login collection,
// or ErrLocked without any prompt.
func (c *Client) unlockedCollection() (string, error) {
	collection, locked, err := c.collectionState()
	if err != nil {
		return "", err
	}
	if locked {
		return "", ErrLocked
	}
	return collection, nil
}

func attributes(service, account string) map[string]string {
	return map[string]string{"username": account, "service": service}
}

// find returns the first item for (service, account). An empty search on a
// collection that is locked again by then is ErrLocked, never ErrNotFound:
// a locked collection may hide its items from a search.
func (c *Client) find(collection, service, account string) (string, error) {
	ctx, cancel := c.call()
	items, err := c.bus.SearchItems(ctx, collection, attributes(service, account))
	cancel()
	if err != nil {
		return "", readFailure("search", err)
	}
	if len(items) > 0 {
		return items[0], nil
	}
	ctx, cancel = c.call()
	locked, err := c.bus.Locked(ctx, collection)
	cancel()
	if err != nil {
		return "", readFailure("collection state", err)
	}
	if locked {
		return "", ErrLocked
	}
	return "", ErrNotFound
}

func readFailure(step string, err error) error {
	if errors.Is(err, ErrObjectLocked) {
		return ErrLocked
	}
	return fmt.Errorf("secret service %s: %w", step, err)
}

// writeFailure maps a failed CreateItem or DeleteItem. A call abandoned at
// its deadline may still be applied by the daemon.
func writeFailure(step string, err error) error {
	switch {
	case errors.Is(err, ErrObjectLocked):
		return ErrLocked
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%w: %s", ErrOutcomeUnknown, step)
	default:
		return fmt.Errorf("secret service %s: %w", step, err)
	}
}

func (c *Client) openSession() (string, func(), error) {
	ctx, cancel := c.call()
	session, err := c.bus.OpenSession(ctx)
	cancel()
	if err != nil {
		return "", nil, readFailure("open session", err)
	}
	return session, func() {
		ctx, cancel := c.call()
		_ = c.bus.CloseSession(ctx, session)
		cancel()
	}, nil
}

// Get reads the item's value. It never prompts.
func (c *Client) Get(service, account string) (string, error) {
	collection, err := c.unlockedCollection()
	if err != nil {
		return "", err
	}
	item, err := c.find(collection, service, account)
	if err != nil {
		return "", err
	}
	session, closeSession, err := c.openSession()
	if err != nil {
		return "", err
	}
	defer closeSession()
	ctx, cancel := c.call()
	value, err := c.bus.GetSecret(ctx, item, session)
	cancel()
	if err != nil {
		return "", readFailure("get secret", err)
	}
	return string(value), nil
}

// Set creates or replaces the item. It never prompts: a prompt path in the
// answer means the daemon wants to ask first, and the write was not made.
func (c *Client) Set(service, account, value string) error {
	collection, err := c.unlockedCollection()
	if err != nil {
		return err
	}
	session, closeSession, err := c.openSession()
	if err != nil {
		return err
	}
	defer closeSession()
	ctx, cancel := c.call()
	prompt, err := c.bus.CreateItem(ctx, collection, NewItem{
		Label:       fmt.Sprintf("Password for '%s' on '%s'", account, service),
		Attributes:  attributes(service, account),
		ContentType: "text/plain; charset=utf8",
		Value:       []byte(value),
	}, session)
	cancel()
	if err != nil {
		return writeFailure("create item", err)
	}
	if prompt != NoPrompt {
		return ErrLocked
	}
	return nil
}

// Delete removes the first item for (service, account). It never prompts.
// The delete names the item's object path, so a delete the daemon applies
// late cannot remove an item created after it.
func (c *Client) Delete(service, account string) error {
	collection, err := c.unlockedCollection()
	if err != nil {
		return err
	}
	item, err := c.find(collection, service, account)
	if err != nil {
		return err
	}
	ctx, cancel := c.call()
	prompt, err := c.bus.DeleteItem(ctx, item)
	cancel()
	if err != nil {
		return writeFailure("delete item", err)
	}
	if prompt != NoPrompt {
		return ErrLocked
	}
	return nil
}
