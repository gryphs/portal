package api

import (
	"context"
	"sync"
)

const terminalWindow = 512 << 10

// outputWindow limits the amount of output waiting on xterm's parser. The
// WebSocket write buffer alone cannot detect a slow browser renderer.
type outputWindow struct {
	mu          sync.Mutex
	outstanding int
	changed     chan struct{}
}

func (w *outputWindow) reserve(ctx context.Context, n int) error {
	if n <= 0 || n > terminalWindow {
		return errInput
	}
	for {
		w.mu.Lock()
		if w.outstanding+n <= terminalWindow {
			w.outstanding += n
			w.mu.Unlock()
			return nil
		}
		if w.changed == nil {
			w.changed = make(chan struct{})
		}
		wait := w.changed
		w.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-wait:
		}
	}
}

func (w *outputWindow) acknowledge(n int) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if n <= 0 || n > w.outstanding {
		return false
	}
	w.outstanding -= n
	if w.changed != nil {
		close(w.changed)
		w.changed = nil
	}
	return true
}
