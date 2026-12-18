//go:build linux

package secretservice

import (
	"context"
	"errors"
	"slices"
	"sync"

	dbus "github.com/godbus/dbus/v5"
)

const (
	serviceName         = "org.freedesktop.secrets"
	servicePath         = "/org/freedesktop/secrets"
	serviceInterface    = "org.freedesktop.Secret.Service"
	collectionInterface = "org.freedesktop.Secret.Collection"
	itemInterface       = "org.freedesktop.Secret.Item"
	sessionInterface    = "org.freedesktop.Secret.Session"
	promptInterface     = "org.freedesktop.Secret.Prompt"
	propertiesGet       = "org.freedesktop.DBus.Properties.Get"
	errorIsLocked       = "org.freedesktop.Secret.Error.IsLocked"

	// The same collection choice as go-keyring v0.2.6
	// (secret_service.GetLoginCollection): "login" when the service lists
	// it, else the default alias.
	loginCollectionPath   = "/org/freedesktop/secrets/collection/login"
	defaultAliasPath      = "/org/freedesktop/secrets/aliases/default"
	plainSessionAlgorithm = "plain"
)

// DBus is the Bus over the session bus (the shared godbus connection, which
// reconnects when it was closed). Every method call carries its context.
type DBus struct{}

// secret is the Secret Service Secret struct (oayays), as go-keyring sends it.
type secret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

func (DBus) object(path string) (dbus.BusObject, error) {
	conn, err := dbus.SessionBus()
	if err != nil {
		return nil, err
	}
	return conn.Object(serviceName, dbus.ObjectPath(path)), nil
}

func (b DBus) call(ctx context.Context, path, method string, args ...any) *dbus.Call {
	obj, err := b.object(path)
	if err != nil {
		return &dbus.Call{Err: err}
	}
	call := obj.CallWithContext(ctx, method, 0, args...)
	if call.Err != nil {
		call.Err = mapError(ctx, call.Err)
	}
	return call
}

// mapError turns IsLocked into ErrObjectLocked and keeps a context error
// visible to errors.Is (a call abandoned at its deadline).
func mapError(ctx context.Context, err error) error {
	var dbusErr dbus.Error
	if errors.As(err, &dbusErr) && dbusErr.Name == errorIsLocked {
		return ErrObjectLocked
	}
	if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(err, ctxErr) {
		return errors.Join(ctxErr, err)
	}
	return err
}

func (b DBus) LoginCollection(ctx context.Context) (string, error) {
	var collections dbus.Variant
	if err := b.call(ctx, servicePath, propertiesGet, serviceInterface, "Collections").Store(&collections); err != nil {
		return "", err
	}
	if paths, ok := collections.Value().([]dbus.ObjectPath); ok && slices.Contains(paths, dbus.ObjectPath(loginCollectionPath)) {
		return loginCollectionPath, nil
	}
	return defaultAliasPath, nil
}

func (b DBus) Locked(ctx context.Context, collection string) (bool, error) {
	var locked dbus.Variant
	if err := b.call(ctx, collection, propertiesGet, collectionInterface, "Locked").Store(&locked); err != nil {
		return false, err
	}
	value, ok := locked.Value().(bool)
	if !ok {
		return false, errors.New("secret service: Locked is not a boolean")
	}
	return value, nil
}

func (b DBus) Unlock(ctx context.Context, collection string) (string, error) {
	var unlocked []dbus.ObjectPath
	var prompt dbus.ObjectPath
	if err := b.call(ctx, servicePath, serviceInterface+".Unlock", []dbus.ObjectPath{dbus.ObjectPath(collection)}).Store(&unlocked, &prompt); err != nil {
		return "", err
	}
	return string(prompt), nil
}

func (b DBus) Prompt(ctx context.Context, prompt string) error {
	return b.call(ctx, prompt, promptInterface+".Prompt", "").Err
}

// WatchPrompts adds a match rule for Prompt.Completed and a signal channel
// on the shared connection; stop removes both. godbus delivers every signal
// to every registered channel, so the signals are filtered here and the
// caller still compares the prompt path.
func (DBus) WatchPrompts() (<-chan PromptCompleted, func(), error) {
	conn, err := dbus.SessionBus()
	if err != nil {
		return nil, nil, err
	}
	match := []dbus.MatchOption{dbus.WithMatchInterface(promptInterface), dbus.WithMatchMember("Completed")}
	if err := conn.AddMatchSignal(match...); err != nil {
		return nil, nil, err
	}
	raw := make(chan *dbus.Signal, 8)
	conn.Signal(raw)
	out := make(chan PromptCompleted, 1)
	quit := make(chan struct{})
	go func() {
		for {
			select {
			case <-quit:
				return
			case signal := <-raw:
				if signal == nil || signal.Name != promptInterface+".Completed" || len(signal.Body) < 1 {
					continue
				}
				dismissed, ok := signal.Body[0].(bool)
				if !ok {
					continue
				}
				select {
				case out <- PromptCompleted{Path: string(signal.Path), Dismissed: dismissed}:
				case <-quit:
					return
				}
			}
		}
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			close(quit)
			conn.RemoveSignal(raw)
			_ = conn.RemoveMatchSignal(match...)
		})
	}
	return out, stop, nil
}

func (b DBus) OpenSession(ctx context.Context) (string, error) {
	var output dbus.Variant
	var session dbus.ObjectPath
	if err := b.call(ctx, servicePath, serviceInterface+".OpenSession", plainSessionAlgorithm, dbus.MakeVariant("")).Store(&output, &session); err != nil {
		return "", err
	}
	return string(session), nil
}

func (b DBus) CloseSession(ctx context.Context, session string) error {
	return b.call(ctx, session, sessionInterface+".Close").Err
}

func (b DBus) SearchItems(ctx context.Context, collection string, attributes map[string]string) ([]string, error) {
	var results []dbus.ObjectPath
	if err := b.call(ctx, collection, collectionInterface+".SearchItems", attributes).Store(&results); err != nil {
		return nil, err
	}
	items := make([]string, len(results))
	for i, path := range results {
		items[i] = string(path)
	}
	return items, nil
}

func (b DBus) GetSecret(ctx context.Context, item, session string) ([]byte, error) {
	var value secret
	if err := b.call(ctx, item, itemInterface+".GetSecret", dbus.ObjectPath(session)).Store(&value); err != nil {
		return nil, err
	}
	return value.Value, nil
}

func (b DBus) CreateItem(ctx context.Context, collection string, item NewItem, session string) (string, error) {
	properties := map[string]dbus.Variant{
		itemInterface + ".Label":      dbus.MakeVariant(item.Label),
		itemInterface + ".Attributes": dbus.MakeVariant(item.Attributes),
	}
	value := secret{Session: dbus.ObjectPath(session), Parameters: []byte{}, Value: item.Value, ContentType: item.ContentType}
	var created, prompt dbus.ObjectPath
	if err := b.call(ctx, collection, collectionInterface+".CreateItem", properties, value, true).Store(&created, &prompt); err != nil {
		return "", err
	}
	return string(prompt), nil
}

func (b DBus) DeleteItem(ctx context.Context, item string) (string, error) {
	var prompt dbus.ObjectPath
	if err := b.call(ctx, item, itemInterface+".Delete").Store(&prompt); err != nil {
		return "", err
	}
	return string(prompt), nil
}

var _ Bus = DBus{}
