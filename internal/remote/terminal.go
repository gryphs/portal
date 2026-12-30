package remote

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

type TerminalWork func(context.Context, *Terminal) error

// Terminal is an interactive-only capability. Neither the raw SSH client nor
// a Session that could issue exec or subsystem requests leaves this package.
type Terminal struct{ *pty }

type pty struct {
	conn    *connection
	shell   *ssh.Session
	started atomic.Bool
}

func (p *Pool) Terminal(ctx context.Context, id string, revision uint64, work TerminalWork) error {
	return p.lease(ctx, id, revision, false, func(live context.Context, g *group, target Target) error {
		conn, err := p.dial(live, id, target)
		if err != nil {
			return err
		}
		defer conn.Socket.Close()
		stop := context.AfterFunc(live, func() { conn.Socket.Close() })
		defer stop()
		if live.Err() != nil || g.ctx.Err() != nil {
			return context.Canceled
		}
		if err := conn.Socket.SetDeadline(time.Now().Add(HandshakeTimeout)); err != nil {
			return ErrConnect
		}
		shell, err := conn.NewSession()
		if err != nil {
			return ErrConnect
		}
		defer shell.Close()
		return work(live, &Terminal{&pty{conn: conn, shell: shell}})
	})
}

func ValidTerminalSize(rows, cols int) bool {
	return cols >= 2 && cols <= 500 && rows >= 1 && rows <= 250
}

func (t *Terminal) Start(rows, cols int, output io.Writer) (io.Writer, error) {
	if t == nil || t.pty == nil || output == nil || !ValidTerminalSize(rows, cols) || !t.started.CompareAndSwap(false, true) {
		return nil, ErrTarget
	}
	stdin, err := t.shell.StdinPipe()
	if err != nil {
		return nil, ErrConnect
	}
	t.shell.Stdout, t.shell.Stderr = output, output
	if err := t.shell.RequestPty("xterm-256color", rows, cols, ssh.TerminalModes{
		ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 38400, ssh.TTY_OP_OSPEED: 38400,
	}); err != nil {
		return nil, ErrConnect
	}
	if err := t.shell.Shell(); err != nil {
		return nil, ErrConnect
	}
	if err := t.conn.Socket.SetDeadline(time.Time{}); err != nil {
		return nil, ErrConnect
	}
	return stdin, nil
}

func (t *Terminal) WindowChange(rows, cols int) error {
	if t == nil || t.pty == nil || !t.started.Load() || !ValidTerminalSize(rows, cols) {
		return ErrTarget
	}
	return t.shell.WindowChange(rows, cols)
}

func (t *Terminal) Wait() int {
	if t == nil || t.pty == nil || !t.started.Load() {
		return -1
	}
	err := t.shell.Wait()
	if err == nil {
		return 0
	}
	var exit *ssh.ExitError
	if errors.As(err, &exit) {
		return exit.ExitStatus()
	}
	return -1
}
