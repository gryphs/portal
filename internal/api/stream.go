package api

import (
	"context"
	"io"
	"sync"
)

// streamOutput retains only the unacknowledged PTY output of an opted-in
// session, never user input. Offsets refer to raw bytes in one logical stream
// across WebSocket connections. The fixed-size ring provides SSH backpressure
// even while detached. Only the current attachment may read or acknowledge.
type streamOutput struct {
	ctx                 context.Context
	mu                  sync.Mutex
	ring                []byte
	head, offered, tail uint64
	changed             chan struct{}
	flight              flight
	ended               bool
	status              int
}

// On reattach keep the byte positions, but discard measurements from the old
// network path. The sender and reader of the previous socket have both left.
func (s *streamOutput) attach(wire *terminalWire) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flight = flight{wire: wire}
}

func (s *streamOutput) changedLocked() {
	if s.changed != nil {
		close(s.changed)
		s.changed = nil
	}
}

func (s *streamOutput) waitLocked(ctx context.Context) error {
	if s.changed == nil {
		s.changed = make(chan struct{})
	}
	changed := s.changed
	s.mu.Unlock()
	select {
	case <-changed:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *streamOutput) Write(b []byte) (int, error) {
	n := len(b)
	if n == 0 {
		return 0, nil
	}
	if n > terminalWindow {
		return 0, errInput
	}
	for {
		if err := s.ctx.Err(); err != nil {
			return 0, err
		}
		s.mu.Lock()
		if s.ended {
			s.mu.Unlock()
			return 0, io.ErrClosedPipe
		}
		if s.tail-s.head+uint64(n) <= terminalWindow {
			if s.ring == nil {
				s.ring = make([]byte, terminalWindow)
			}
			k := copy(s.ring[s.tail%terminalWindow:], b)
			copy(s.ring, b[k:])
			s.tail += uint64(n)
			s.changedLocked()
			s.mu.Unlock()
			return n, nil
		}
		if err := s.waitLocked(s.ctx); err != nil {
			return 0, err
		}
	}
}

func (s *streamOutput) acknowledge(offset int) bool {
	if offset < 0 {
		return false
	}
	pos := uint64(offset)
	s.mu.Lock()
	defer s.mu.Unlock()
	if pos < s.head || pos > s.offered {
		return false
	}
	if pos > s.head {
		// Discard acknowledged output immediately, including wrapped portions.
		count := pos - s.head
		first := min(count, terminalWindow-s.head%terminalWindow)
		clear(s.ring[s.head%terminalWindow:][:first])
		clear(s.ring[:count-first])
		s.head = pos
		s.flight.parsed(pos)
		s.changedLocked()
	}
	return true
}

func (s *streamOutput) contains(offset uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.ended && offset >= s.head && offset <= s.offered
}

// read copies up to one frame into attachment-owned memory, so a delayed
// socket write cannot observe the ring being reused after an acknowledgement.
func (s *streamOutput) read(ctx context.Context, offset uint64, b []byte) (n, exit int, err error) {
	for {
		if err := ctx.Err(); err != nil {
			return 0, 0, err
		}
		s.mu.Lock()
		if offset < s.head || offset > s.tail {
			s.mu.Unlock()
			return 0, 0, errInput
		}
		if offset < s.tail {
			room := s.flight.room(int(offset - s.head))
			if room == 0 {
				s.flight.limited = true
				if err := s.waitLocked(ctx); err != nil {
					return 0, 0, err
				}
				continue
			}
			n = min(len(b), int(s.tail-offset), room)
			k := copy(b[:n], s.ring[offset%terminalWindow:])
			copy(b[k:n], s.ring)
			s.offered = max(s.offered, offset+uint64(n))
			s.flight.sent(offset + uint64(n))
			s.mu.Unlock()
			return n, 0, nil
		}
		if s.ended {
			code := s.status
			s.mu.Unlock()
			return 0, code, io.EOF
		}
		if err := s.waitLocked(ctx); err != nil {
			return 0, 0, err
		}
	}
}

func (s *streamOutput) finish(code int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ended = true
	s.status = code
	s.changedLocked()
}
func (s *streamOutput) clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.ring)
	s.ring = nil
	s.ended = true
	s.changedLocked()
}
