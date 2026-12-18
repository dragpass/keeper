package secretservice

import dbus "github.com/godbus/dbus/v5"

const promptCompleted = "org.freedesktop.Secret.Prompt.Completed"

// forwardPromptSignals copies Prompt.Completed signals from raw to out until
// quit closes. godbus closes raw when the connection closes; out is then
// closed too, so the waiting flight ends instead of this loop spinning on a
// closed channel.
func forwardPromptSignals(raw <-chan *dbus.Signal, out chan<- PromptCompleted, quit <-chan struct{}) {
	for {
		select {
		case <-quit:
			return
		case signal, ok := <-raw:
			if !ok {
				close(out)
				return
			}
			if signal == nil || signal.Name != promptCompleted || len(signal.Body) < 1 {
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
}
