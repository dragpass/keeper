package secretservice

import (
	"context"
	"sync"
)

const (
	fakeCollection = "/org/freedesktop/secrets/collection/login"
	fakePrompt     = "/org/freedesktop/secrets/prompt/u1"
)

// fakeBus is the Secret Service as the adapter sees it. Its prompt never
// completes until the test calls complete, and every method call is
// recorded by name in ops.
type fakeBus struct {
	mu        sync.Mutex
	locked    bool
	items     map[string]fakeItem // item path -> item
	nextItem  int
	ops       []string
	watchers  map[int]chan PromptCompleted
	nextWatch int
	watches   int // subscriptions opened
	unwatched int // subscriptions removed
	prompted  chan struct{}

	// createPrompt makes CreateItem and DeleteItem answer with a prompt path
	// (what a daemon does when it wants to ask first).
	createPrompt bool
	// block makes the named method wait until its context ends.
	block map[string]bool
	// relockOnSearch locks the collection right after SearchItems answers.
	relockOnSearch bool
	// owner is the unique bus name of the service; ownerErr fails the lookup.
	owner    string
	ownerErr error
	// stateErr fails LoginCollection and Locked (no Secret Service).
	stateErr error
}

type fakeItem struct {
	label       string
	attributes  map[string]string
	contentType string
	value       []byte
}

func newFakeBus() *fakeBus {
	return &fakeBus{
		items:    map[string]fakeItem{},
		watchers: map[int]chan PromptCompleted{},
		prompted: make(chan struct{}, 16),
		block:    map[string]bool{},
		owner:    ":1.10",
	}
}

func (b *fakeBus) setOwner(owner string) {
	b.mu.Lock()
	b.owner = owner
	b.mu.Unlock()
}

// endWatches closes every open subscription channel, as a closed session bus
// connection does.
func (b *fakeBus) endWatches() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, ch := range b.watchers {
		close(ch)
		delete(b.watchers, id)
	}
}

func (b *fakeBus) ServiceOwner(context.Context) (string, error) {
	b.record("ServiceOwner")
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.owner, b.ownerErr
}

func (b *fakeBus) record(op string) {
	b.mu.Lock()
	b.ops = append(b.ops, op)
	b.mu.Unlock()
}

func (b *fakeBus) count(op string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, o := range b.ops {
		if o == op {
			n++
		}
	}
	return n
}

func (b *fakeBus) opsSnapshot() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.ops...)
}

func (b *fakeBus) wait(ctx context.Context, op string) error {
	b.mu.Lock()
	blocked := b.block[op]
	b.mu.Unlock()
	if !blocked {
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}

func (b *fakeBus) setLocked(v bool) {
	b.mu.Lock()
	b.locked = v
	b.mu.Unlock()
}

// complete emits Completed for path to every open subscription.
func (b *fakeBus) complete(path string, dismissed bool) {
	b.mu.Lock()
	if path == fakePrompt && !dismissed {
		b.locked = false
	}
	var chans []chan PromptCompleted
	for _, ch := range b.watchers {
		chans = append(chans, ch)
	}
	b.mu.Unlock()
	for _, ch := range chans {
		ch <- PromptCompleted{Path: path, Dismissed: dismissed}
	}
}

func (b *fakeBus) openWatches() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.watches - b.unwatched
}

func (b *fakeBus) LoginCollection(ctx context.Context) (string, error) {
	b.record("LoginCollection")
	b.mu.Lock()
	stateErr := b.stateErr
	b.mu.Unlock()
	if stateErr != nil {
		return "", stateErr
	}
	return fakeCollection, b.wait(ctx, "LoginCollection")
}

func (b *fakeBus) Locked(ctx context.Context, _ string) (bool, error) {
	b.record("Locked")
	if err := b.wait(ctx, "Locked"); err != nil {
		return false, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.locked, nil
}

func (b *fakeBus) Unlock(ctx context.Context, _ string) (string, error) {
	b.record("Unlock")
	if err := b.wait(ctx, "Unlock"); err != nil {
		return "", err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.locked {
		return NoPrompt, nil
	}
	return fakePrompt, nil
}

func (b *fakeBus) Prompt(ctx context.Context, _ string) error {
	b.record("Prompt")
	b.prompted <- struct{}{}
	return b.wait(ctx, "Prompt")
}

func (b *fakeBus) WatchPrompts() (<-chan PromptCompleted, func(), error) {
	b.record("WatchPrompts")
	ch := make(chan PromptCompleted, 4)
	b.mu.Lock()
	id := b.nextWatch
	b.nextWatch++
	b.watchers[id] = ch
	b.watches++
	b.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.watchers, id)
			b.unwatched++
			b.mu.Unlock()
		})
	}, nil
}

func (b *fakeBus) OpenSession(ctx context.Context) (string, error) {
	b.record("OpenSession")
	return "/org/freedesktop/secrets/session/s1", b.wait(ctx, "OpenSession")
}

func (b *fakeBus) CloseSession(context.Context, string) error {
	b.record("CloseSession")
	return nil
}

func (b *fakeBus) SearchItems(ctx context.Context, _ string, attributes map[string]string) ([]string, error) {
	b.record("SearchItems")
	if err := b.wait(ctx, "SearchItems"); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var found []string
	if !b.locked {
		for path, item := range b.items {
			if item.attributes["service"] == attributes["service"] && item.attributes["username"] == attributes["username"] {
				found = append(found, path)
			}
		}
	}
	if b.relockOnSearch {
		b.locked = true
	}
	return found, nil
}

func (b *fakeBus) GetSecret(ctx context.Context, item, _ string) ([]byte, error) {
	b.record("GetSecret")
	if err := b.wait(ctx, "GetSecret"); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.locked {
		return nil, ErrObjectLocked
	}
	return append([]byte(nil), b.items[item].value...), nil
}

func (b *fakeBus) CreateItem(ctx context.Context, _ string, item NewItem, _ string) (string, error) {
	b.record("CreateItem")
	if err := b.wait(ctx, "CreateItem"); err != nil {
		return "", err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.locked {
		return "", ErrObjectLocked
	}
	if b.createPrompt {
		return "/org/freedesktop/secrets/prompt/c1", nil
	}
	for path, existing := range b.items {
		if existing.attributes["service"] == item.Attributes["service"] && existing.attributes["username"] == item.Attributes["username"] {
			delete(b.items, path)
		}
	}
	b.nextItem++
	b.items["/item/"+string(rune('a'+b.nextItem))] = fakeItem{
		label: item.Label, attributes: item.Attributes, contentType: item.ContentType, value: append([]byte(nil), item.Value...),
	}
	return NoPrompt, nil
}

func (b *fakeBus) DeleteItem(ctx context.Context, item string) (string, error) {
	b.record("DeleteItem")
	if err := b.wait(ctx, "DeleteItem"); err != nil {
		return "", err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.locked {
		return "", ErrObjectLocked
	}
	if b.createPrompt {
		return "/org/freedesktop/secrets/prompt/d1", nil
	}
	delete(b.items, item)
	return NoPrompt, nil
}

var _ Bus = (*fakeBus)(nil)
