package remote

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"portal/internal/linux"
)

// Tools is scoped to one admitted operation. It intentionally exposes no
// socket, SSH client, interactive session or general-purpose SFTP client.
type Tools struct {
	ctx    context.Context
	link   *link
	port   int
	change linux.Change
	*leaseState
}

// Copies of a handle share all authorization state. A callback cannot
// duplicate its one write or race two concurrent calls by copying Tools.
type leaseState struct {
	mu             sync.Mutex
	pending        *read
	previous       linux.Command
	readback       linux.Command
	reply          []byte
	written        bool
	started        atomic.Bool
	sampleReserved bool
}

type Work func(context.Context, *Tools) error

// WriteStarted distinguishes loss of a preflight from loss of the result
// after starting an approved command or an SFTP mutation.
func (t *Tools) WriteStarted() bool { return t.started.Load() }

func (t *Tools) authorize(change linux.Change) error {
	if err := t.ctx.Err(); err != nil {
		return err
	}
	if change == (linux.Change{}) || change != t.change || t.written {
		return linux.ErrProtected
	}
	t.written = true
	return nil
}

// Run only accepts an opaque Linux command. A mutation needs both an exact,
// single-use grant and its own successful live check on this lease.
func (t *Tools) Run(command linux.Command) ([]byte, error) {
	if t == nil || t.leaseState == nil {
		return nil, linux.ErrProtected
	}
	if !t.mu.TryLock() {
		return nil, ErrBusy
	}
	defer t.mu.Unlock()
	if err := t.ctx.Err(); err != nil {
		return nil, err
	}
	previous, reply := t.previous, t.reply
	readback := t.readback
	t.previous, t.reply, t.readback = linux.Command{}, nil, linux.Command{}
	plan, err := command.Prepare(t.port)
	if err != nil {
		return nil, err
	}
	if plan.Access == linux.Write {
		if previous != plan.Prerequisite || plan.Change.Action != t.change.Action || plan.Change.Resource != t.change.Resource || t.written {
			return nil, linux.ErrProtected
		}
		confirmed, err := command.Confirm(t.change, reply, t.port)
		if err != nil {
			return nil, err
		}
		if err := t.authorize(confirmed); err != nil {
			return nil, err
		}
		out, err := t.link.dispatch(t.ctx, plan, t.leaseState)
		if t.started.Load() {
			t.readback = plan.Readback
		}
		return out, err
	}
	if plan.Access != linux.Read {
		return nil, linux.ErrProtected
	}
	// The mutation admission covers one catalogue-declared readback on
	// this lease. An exhausted inspection bucket must not hide a partial
	// firewall update. No cache or unrelated query can use this reservation.
	if t.written && readback == command {
		return t.link.dispatch(t.ctx, plan, nil)
	}
	if plan.Workload == linux.Sample && t.sampleReserved {
		t.sampleReserved = false
		return t.link.dispatch(t.ctx, plan, nil)
	}
	// Never share or reuse a write prerequisite. Commit a cached read only
	// after the application has validated the result.
	if plan.CacheTTL > 0 && t.change == (linux.Change{}) && t.pending == nil {
		var out []byte
		out, t.pending, err = t.link.query(t.ctx, command, plan)
		return out, err
	}
	out, err := t.link.execute(t.ctx, plan)
	if err == nil && command.IsPreflight() && !t.written && t.change != (linux.Change{}) {
		t.previous = command
		t.reply = bytes.Clone(out)
	}
	return out, err
}

const stderrLimit = 256 << 10

// Overflow aborts this channel even when the peer never stops writing.
// Neither stderr nor the peer's error strings are logged or propagated.
type boundedOutput struct {
	dst    io.Writer
	left   int
	cancel context.CancelCauseFunc
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > b.left {
		b.cancel(ErrLimit)
		return 0, ErrLimit
	}
	b.left -= len(p)
	return b.dst.Write(p)
}

func (l *link) execute(parent context.Context, plan linux.Plan) ([]byte, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	// Each actual read (including a live preflight) needs a permit.
	if plan.Access != linux.Read || plan.Change != (linux.Change{}) {
		return nil, linux.ErrProtected
	}
	var kind activity
	switch plan.Workload {
	case linux.Sample:
		kind = sample
	case linux.Query:
		kind = query
	case linux.Inspection:
		kind = inspect
	case linux.Scan:
		kind = scan
	default:
		return nil, linux.ErrInput
	}
	slot, err := l.pool.limits.admit(l.target.Network(), kind)
	if err != nil {
		return nil, err
	}
	defer slot.release()
	return l.dispatch(parent, plan, nil)
}

func (l *link) dispatch(parent context.Context, plan linux.Plan, write *leaseState) ([]byte, error) {
	if write == nil && plan.Access != linux.Read || write != nil && (plan.Access != linux.Write || !write.written) {
		return nil, linux.ErrProtected
	}
	ctx, stop := context.WithTimeout(parent, plan.Timeout)
	defer stop()
	var out bytes.Buffer
	err := l.conn.session(ctx, func(_ context.Context, s *ssh.Session, cancel context.CancelCauseFunc) error {
		if plan.Input != "" {
			s.Stdin = strings.NewReader(plan.Input)
		}
		s.Stdout = &boundedOutput{&out, plan.Limit, cancel}
		s.Stderr = &boundedOutput{io.Discard, stderrLimit, cancel}
		if write != nil {
			write.started.Store(true)
		}
		if err := s.Run(plan.Script); err != nil {
			var exit *ssh.ExitError
			if errors.As(err, &exit) {
				return &linux.ExecError{Status: exit.ExitStatus()}
			}
			if plan.Workload == linux.Scan {
				l.pool.limits.deferScan(l.target.Network(), plan.Timeout)
			}
			return ErrConnect
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Cancellation normally closes only this channel. The SSH library has no
// context-aware channel open or close. A peer that stops responding even to
// channel close must not retain an unbounded number of blocked goroutines.
func (c *connection) session(parent context.Context, fn func(context.Context, *ssh.Session, context.CancelCauseFunc) error) error {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	if err := ctx.Err(); err != nil {
		return err
	}
	var current atomic.Pointer[ssh.Session]
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		fallback := time.AfterFunc(5*time.Second, func() { c.Socket.Close() })
		defer fallback.Stop()
		if s := current.Load(); s != nil {
			s.Close()
		}
		<-done
	})
	defer close(done)
	defer stop()
	open := time.AfterFunc(HandshakeTimeout, func() { cancel(ErrTimeout) })
	s, err := c.NewSession()
	open.Stop()
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		var rejected *ssh.OpenChannelError
		if errors.As(err, &rejected) && rejected.Reason == ssh.ResourceShortage {
			return ErrBusy
		}
		return ErrConnect
	}
	defer s.Close()
	current.Store(s)
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	err = fn(ctx, s, cancel)
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	return err
}
