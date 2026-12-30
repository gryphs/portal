package remote

import (
	"context"
	"sync"
	"time"

	"portal/internal/linux"
)

const (
	MaxActive  = 64
	MaxPerHost = 6
	MaxIdle    = 64
	IdleTTL    = 90 * time.Second
)

// Target must be comparable. Any edit to identity or credentials increases
// Revision, preventing a previously authenticated transport from being reused.
type Target struct {
	Endpoint
	Pin      string
	Revision uint64
}

type Source interface {
	Target(id string) (Target, error)
	Credential(id string, revision uint64) (Credential, error)
}

type TerminalWork func(context.Context, *Connection) error

type idleConn struct {
	conn     *Connection
	target   Target
	lastUsed time.Time
}

type group struct {
	ctx    context.Context
	cancel context.CancelFunc
	active int
	idle   *idleConn
}

// Pool leases each connection to exactly one operation at a time. Closing a
// canceled operation's socket therefore cannot disrupt another user. PTYs
// always get dedicated connections.
type Pool struct {
	dialer Dialer
	source Source
	mu     sync.Mutex
	groups map[string]*group
	active int
	idle   int
	closed bool
}

func NewPool(d Dialer, s Source) *Pool {
	return &Pool{dialer: d, source: s, groups: make(map[string]*group)}
}

func (p *Pool) take(id string, dedicated bool) (*group, *idleConn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, nil, context.Canceled
	}
	if p.active >= MaxActive {
		return nil, nil, ErrBusy
	}
	g := p.groups[id]
	if g == nil {
		ctx, cancel := context.WithCancel(context.Background())
		g = &group{ctx: ctx, cancel: cancel}
		p.groups[id] = g
	}
	if g.active >= MaxPerHost {
		return nil, nil, ErrBusy
	}
	p.active++
	g.active++
	var idle *idleConn
	if !dedicated && g.idle != nil {
		idle = g.idle
		g.idle = nil
		p.idle--
	}
	return g, idle, nil
}

func (p *Pool) release(id string, g *group, conn *Connection, target Target, cache bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.active--
	g.active--
	if conn != nil {
		if cache && !p.closed && p.groups[id] == g && g.idle == nil && p.idle < MaxIdle {
			g.idle = &idleConn{conn: conn, target: target, lastUsed: time.Now()}
			p.idle++
		} else {
			conn.Socket.Close()
		}
	}
	if g.active == 0 && g.idle == nil && p.groups[id] == g {
		g.cancel()
		delete(p.groups, id)
	}
}

func (p *Pool) Tools(ctx context.Context, id string, revision uint64, change linux.Change, work Work) error {
	return p.use(ctx, id, revision, false, func(live context.Context, conn *Connection) error {
		return work(live, &Tools{ctx: live, conn: conn, port: conn.port, change: change})
	})
}

func (p *Pool) Terminal(ctx context.Context, id string, revision uint64, work TerminalWork) error {
	return p.use(ctx, id, revision, true, work)
}

// use registers a lease before looking up the target. An inventory mutation
// calls Invalidate after its transaction commits, canceling in-flight dials as
// well as established sessions. Only a transport health check may be retried.
// A work callback is invoked at most once.
func (p *Pool) use(ctx context.Context, id string, revision uint64, dedicated bool, work TerminalWork) (err error) {
	g, idle, err := p.take(id, dedicated)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(g.ctx, cancel)
	defer stop()
	defer cancel()
	var conn *Connection
	var target Target
	cache := false
	defer func() { p.release(id, g, conn, target, cache) }()
	if idle != nil {
		conn = idle.conn
	}
	target, err = p.source.Target(id)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if revision == 0 || target.Revision != revision {
		return ErrRevision
	}
	if idle != nil && (idle.target != target || time.Since(idle.lastUsed) >= IdleTTL || !idle.conn.alive(ctx)) {
		conn.Socket.Close()
		conn = nil
	}
	if conn == nil {
		cred, err := p.source.Credential(id, target.Revision)
		if err != nil {
			return err
		}
		conn, err = p.dialer.Dial(ctx, target.Endpoint, target.Pin, cred)
		if err != nil {
			return err
		}
	}
	stopIO := context.AfterFunc(ctx, func() { conn.Socket.Close() })
	defer stopIO()
	if err := ctx.Err(); err != nil {
		return err
	}
	conn.port = target.Port
	err = work(ctx, conn)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	cache = err == nil && !dedicated && stopIO()
	return err
}

func (c *Connection) alive(ctx context.Context) bool {
	stop := context.AfterFunc(ctx, func() { c.Socket.Close() })
	defer stop()
	if c.Socket.SetDeadline(time.Now().Add(2*time.Second)) != nil {
		return false
	}
	_, _, err := c.SendRequest("keepalive@openssh.com", true, nil)
	return err == nil && c.Socket.SetDeadline(time.Time{}) == nil && stop()
}

func (p *Pool) discard(id string, g *group) {
	if g.idle != nil {
		g.idle.conn.Socket.Close()
		g.idle = nil
		p.idle--
	}
	g.cancel()
	delete(p.groups, id)
}

func (p *Pool) Invalidate(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if g := p.groups[id]; g != nil {
		p.discard(id, g)
	}
}

func (p *Pool) Sweep() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, g := range p.groups {
		if g.idle != nil && time.Since(g.idle.lastUsed) >= IdleTTL {
			g.idle.conn.Socket.Close()
			g.idle = nil
			p.idle--
		}
		if g.idle == nil && g.active == 0 {
			p.discard(id, g)
		}
	}
}

func (p *Pool) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for id, g := range p.groups {
		p.discard(id, g)
	}
}
