package api

import (
	"context"
	"sync"
	"time"
)

const (
	terminalWindow = 512 << 10
	initialFlight  = 128 << 10
)

// flight limits how much unparsed PTY output we put ahead of the next echo
// or ping. It operates inside the owner’s mutex, independently of TCP and of
// the hard 512 KiB storage limit. Sample at most once per ACK round, not once
// per frame. A high but stable RTT is not by itself a reason to throttle.
type flight struct {
	wire    *terminalWire
	limit   int
	marker  uint64
	started time.Time
	limited bool
}

func (f *flight) room(pending int) int {
	if f.wire == nil {
		return terminalWindow - pending
	}
	if f.limit == 0 {
		f.limit = initialFlight
	}
	// A new heartbeat can arrive between ACKs. Don't enqueue any more
	// behind the outstanding data until the smaller window has room.
	limit := f.limit
	if sample := f.wire.quality.Load(); sample != nil && sample.congested {
		limit = min(limit, initialFlight)
	}
	return max(0, limit-pending)
}

func (f *flight) sent(end uint64) {
	if f.wire != nil && f.started.IsZero() {
		f.started, f.marker = time.Now(), end
	}
}

func (f *flight) parsed(end uint64) {
	if f.started.IsZero() || end < f.marker {
		return
	}
	budget := 500 * time.Millisecond
	sample := f.wire.quality.Load()
	if sample != nil {
		budget = max(budget, sample.rtt+max(250*time.Millisecond, 4*sample.jitter))
	}
	stalled := time.Since(f.started) > budget
	if stalled {
		f.limit = max(64<<10, f.limit/2)
	}
	if sample != nil && sample.congested {
		// Avoid building a long queue behind TCP retransmissions, even
		// when the elevated RTT has already entered the smoothed baseline.
		f.limit = min(f.limit, initialFlight)
	} else if f.limited && !stalled {
		f.limit = min(terminalWindow, f.limit+f.limit/2)
	}
	f.started, f.limited = time.Time{}, false
}

// Unprotected connections acknowledge relative byte counts. Protected ones
// use the same flight controller with absolute positions in streamOutput.
type outputWindow struct {
	mu          sync.Mutex
	flight      flight
	sent        uint64
	outstanding int
	changed     chan struct{}
}

func (w *outputWindow) reserve(ctx context.Context, n int) error {
	if n <= 0 || n > terminalWindow || w.flight.wire != nil && n > terminalFrame {
		return errInput
	}
	for {
		w.mu.Lock()
		if n <= w.flight.room(w.outstanding) {
			w.outstanding += n
			w.sent += uint64(n)
			w.flight.sent(w.sent)
			w.mu.Unlock()
			return nil
		}
		w.flight.limited = true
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
	w.flight.parsed(w.sent - uint64(w.outstanding))
	if w.changed != nil {
		close(w.changed)
		w.changed = nil
	}
	return true
}
