package remote

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"portal/internal/linux"
)

const (
	MaxActive  = 64
	MaxPerHost = 6
	MaxIdle    = 64
	IdleTTL    = 90 * time.Second

	// Periodically re-authenticate even a continuously sampled host. Never
	// interrupt a running transfer or change the transport during a lease.
	maxLifetime  = 30 * time.Minute
	authCooldown = 10 * time.Second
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

type group struct {
	id       string
	ctx      context.Context
	cancel   context.CancelFunc
	active   int
	writing  bool
	link     *link
	rejected *rejection
}

// Cache only a sanitized refusal for this exact inventory generation.
// In particular, retain neither the supplied secret nor the peer's error.
type rejection struct {
	target Target
	cause  error
	until  time.Time
}

// A link belongs to one generation of one inventory entry. Waiters share a
// dial but have independent request contexts. ready publishes conn and err
// exactly once. users includes callers still waiting for the handshake.
type link struct {
	target   Target
	ctx      context.Context
	cancel   context.CancelFunc
	ready    chan struct{}
	conn     *connection
	err      error
	users    int
	created  time.Time
	lastUsed time.Time
	lastTool time.Time // last non-monitor use
	cache    responses
	pool     *Pool
}

// Pool multiplexes tool channels on a single authenticated SSH connection per
// node. PTYs share the admission and revocation boundary only. The mutex never
// covers credential loading, dialing, SSH requests or application callbacks.
type Pool struct {
	ctx    context.Context
	cancel context.CancelFunc
	limits *limits
	dialer Dialer
	source Source
	mu     sync.Mutex
	groups map[string]*group
	active int
	idle   int
	reused uint64
	busy   uint64
	hits   atomic.Uint64
	merged atomic.Uint64
	closed bool
	wg     sync.WaitGroup
}

func NewPool(d Dialer, s Source) *Pool {
	ctx, cancel := context.WithCancel(context.Background())
	return &Pool{ctx: ctx, cancel: cancel, dialer: d, source: s, limits: newLimits(), groups: make(map[string]*group)}
}

func (p *Pool) take(id string, writing bool) (*group, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, context.Canceled
	}
	if p.active >= MaxActive {
		p.busy++
		return nil, ErrBusy
	}
	g := p.groups[id]
	if g == nil {
		ctx, cancel := context.WithCancel(p.ctx)
		g = &group{id: id, ctx: ctx, cancel: cancel}
		p.groups[id] = g
	}
	if g.active >= MaxPerHost || writing && g.writing {
		p.busy++
		return nil, ErrBusy
	}
	if writing {
		g.writing = true
	}
	p.active++
	g.active++
	return g, nil
}

func (p *Pool) release(g *group, writing bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.active--
	g.active--
	if writing {
		g.writing = false
	}
	p.prune(g)
}

// lease registers before reading the inventory, so Invalidate also reaches
// concurrent lookups and in-flight dials. No callback is retried.
func (p *Pool) lease(ctx context.Context, id string, revision uint64, writing bool, fn func(context.Context, *group, Target) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	g, err := p.take(id, writing)
	if err != nil {
		return err
	}
	defer p.release(g, writing)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(g.ctx, cancel)
	defer stop()
	target, err := p.source.Target(id)
	if err != nil {
		return err
	}
	if revision == 0 || target.Revision != revision {
		return ErrRevision
	}
	// Budgeting, link identity and the actual dial must agree even if a
	// Source returns a different spelling of the same address.
	target.Endpoint, err = target.Endpoint.Normalize()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	err = fn(ctx, g, target)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if g.ctx.Err() != nil {
		return context.Canceled
	}
	return err
}

func (p *Pool) dial(ctx context.Context, g *group, target Target) (*connection, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	if p.groups[g.id] != g {
		p.mu.Unlock()
		return nil, context.Canceled
	}
	if r := g.rejected; r != nil && r.target == target && time.Now().Before(r.until) {
		p.mu.Unlock()
		return nil, r.cause
	}
	p.mu.Unlock()
	slot, err := p.limits.admit(target.Network(), dialSSH)
	if err != nil {
		return nil, err
	}
	defer slot.release()
	cred, err := p.source.Credential(g.id, target.Revision)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := p.dialer.dial(ctx, target.Endpoint, target.Pin, cred)
	if err != nil && ctx.Err() == nil {
		// Avoid repeating rejected credentials across tools and new PTYs.
		// Transient network failures and cancellations are never cached.
		for _, cause := range []error{ErrAuth, ErrCredential, ErrKey, ErrWeakKey, ErrForbidden} {
			if errors.Is(err, cause) {
				p.mu.Lock()
				if p.groups[g.id] == g {
					g.rejected = &rejection{target: target, cause: cause, until: time.Now().Add(authCooldown)}
				}
				p.mu.Unlock()
				break
			}
		}
	}
	return conn, err
}

// Collect gives the monitor only a sampling capability. Reserve the sample
// before connecting so duplicate inventory entries cannot force extra dials.
func (p *Pool) Collect(ctx context.Context, id string, revision uint64, prev *linux.Snapshot) (linux.Snapshot, error) {
	var snap linux.Snapshot
	err := p.tools(ctx, id, revision, linux.Change{}, linux.Sample, func(_ context.Context, t *Tools) error {
		var err error
		snap, err = linux.Collect(t, prev)
		return err
	})
	return snap, err
}

// ProbeSecurity reserves one inspection before dialing. Background probes
// must not evict recently used interactive tools from the idle pool.
func (p *Pool) ProbeSecurity(ctx context.Context, id string, revision uint64) (linux.ProbeSample, error) {
	var s linux.ProbeSample
	err := p.tools(ctx, id, revision, linux.Change{}, linux.Inspection, func(_ context.Context, t *Tools) error {
		var err error
		s, err = linux.ProbeSecurity(t)
		return err
	})
	return s, err
}

func (p *Pool) Tools(ctx context.Context, id string, revision uint64, change linux.Change, work Work) error {
	return p.tools(ctx, id, revision, change, 0, work)
}

func (p *Pool) tools(ctx context.Context, id string, revision uint64, change linux.Change, reserved linux.Workload, work Work) error {
	sampling := reserved != 0
	if change.Access() == "" || sampling && (change != (linux.Change{}) || reserved != linux.Sample && reserved != linux.Inspection) {
		return linux.ErrProtected
	}
	return p.lease(ctx, id, revision, change != (linux.Change{}), func(live context.Context, g *group, target Target) error {
		// Reserve the complete system mutation before any preflight or
		// reconnect. A write is never queued for automatic execution.
		if sampling || change != (linux.Change{}) && !strings.HasPrefix(change.Action, "file.") {
			kind := control
			switch reserved {
			case linux.Sample:
				kind = sample
			case linux.Inspection:
				kind = inspect
			}
			slot, err := p.limits.admit(target.Network(), kind)
			if err != nil {
				return err
			}
			defer slot.release()
		}
		l, err := p.attach(g, target)
		if err != nil {
			return err
		}
		defer p.detach(g, l, sampling)
		select {
		case <-live.Done():
			return live.Err()
		case <-l.ready:
		}
		if l.err != nil {
			return l.err
		}
		if live.Err() != nil || g.ctx.Err() != nil {
			return context.Canceled
		}
		if l.ctx.Err() != nil {
			return ErrConnect
		}
		ctx, cancel := context.WithCancelCause(live)
		// A browser may be blocked on its own upload or download even
		// after SSH has disconnected. Wake both ends of the operation.
		stopLink := context.AfterFunc(l.ctx, func() { cancel(ErrConnect) })
		state := &leaseState{reserved: reserved}
		t := &Tools{ctx: ctx, link: l, port: target.Port, change: change, leaseState: state}
		if change != (linux.Change{}) {
			l.cache.invalidate(true)
			defer l.cache.invalidate(false)
		}
		success := false
		defer func() {
			stopLink()
			cancel(nil)
			state.mu.Lock()
			defer state.mu.Unlock()
			l.cache.finish(state.pending, success)
			state.pending, state.reply = nil, nil
		}()
		err = work(ctx, t)
		if err != nil && context.Cause(ctx) == ErrConnect {
			return ErrConnect
		}
		success = err == nil && live.Err() == nil && l.ctx.Err() == nil
		return err
	})
}

func (l *link) expired(now time.Time) bool {
	return l.users == 0 && (now.Sub(l.lastUsed) >= IdleTTL || now.Sub(l.created) >= maxLifetime)
}

func (p *Pool) attach(g *group, target Target) (*link, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.groups[g.id] != g {
		return nil, context.Canceled
	}
	now := time.Now()
	if l := g.link; l != nil {
		if l.target != target || l.expired(now) {
			p.disconnect(g)
		} else {
			if l.conn != nil {
				p.reused++
			}
			if l.users == 0 {
				p.idle--
			}
			l.users++
			return l, nil
		}
	}
	ctx, cancel := context.WithCancel(g.ctx)
	l := &link{pool: p, target: target, ctx: ctx, cancel: cancel, ready: make(chan struct{}), users: 1, created: now}
	g.link = l
	p.wg.Go(func() { p.connect(g, l) })
	return l, nil
}

func (p *Pool) connect(g *group, l *link) {
	conn, err := p.dial(l.ctx, g, l.target)
	if err == nil {
		tuneToolSocket(conn.Socket)
	}
	p.mu.Lock()
	if g.link != l {
		// Invalidation, expiry or the last canceled waiter won the race.
		if conn != nil {
			conn.Socket.Close()
		}
		err = context.Canceled
	} else if err != nil {
		p.disconnect(g)
	} else {
		l.conn = conn
	}
	l.err = err
	close(l.ready)
	p.mu.Unlock()
	if err != nil {
		return
	}
	// The SSH client already consumes the wire. Wait observes its shutdown
	// without adding a keepalive round trip to every warm request.
	conn.Wait()
	p.mu.Lock()
	defer p.mu.Unlock()
	if g.link == l {
		p.disconnect(g)
		p.prune(g)
	}
}

func (p *Pool) detach(g *group, l *link, sampling bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	l.users--
	now := time.Now()
	if !sampling {
		l.lastTool = now
	}
	if g.link != l || l.users != 0 {
		return
	}
	if l.conn == nil {
		// No request needs this handshake anymore.
		p.disconnect(g)
		return
	}
	l.lastUsed = now
	p.idle++
	if l.expired(l.lastUsed) {
		p.disconnect(g)
	} else if p.idle > MaxIdle {
		victim := g
		for _, other := range p.groups {
			candidate := other.link
			if candidate == nil || candidate.users != 0 {
				continue
			}
			if candidate.expired(now) {
				victim = other
				break
			}
			if candidate.evictBefore(victim.link, now) {
				victim = other
			}
		}
		p.disconnect(victim)
		p.prune(victim)
	}
}

// Keep recent interactive tool use in LRU order. Background polling is
// cyclic: evicting the oldest connection on every first visit would turn a
// sweep of MaxIdle+1 hosts into zero reuse. Among background-only links keep
// the established set until expiry, disconnection or foreground demand.
func (l *link) evictBefore(other *link, now time.Time) bool {
	recent, otherRecent := now.Sub(l.lastTool) < IdleTTL, now.Sub(other.lastTool) < IdleTTL
	if recent != otherRecent {
		return !recent
	}
	if recent {
		return l.lastTool.Before(other.lastTool)
	}
	return l.created.After(other.created)
}

// disconnect, prune and discard are called with mu held. Closing the raw
// socket also unblocks any outstanding channel setup on a retired link.
func (p *Pool) disconnect(g *group) {
	if l := g.link; l != nil {
		g.link = nil
		l.cancel()
		if l.conn != nil {
			if l.users == 0 {
				p.idle--
			}
			l.conn.Socket.Close()
		}
	}
}

func (p *Pool) prune(g *group) {
	if g.active == 0 && g.link == nil && g.rejected == nil && p.groups[g.id] == g {
		p.discard(g)
	}
}

func (p *Pool) discard(g *group) {
	g.cancel()
	p.disconnect(g)
	delete(p.groups, g.id)
}

func (p *Pool) Invalidate(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if g := p.groups[id]; g != nil {
		p.discard(g)
	}
}

func (p *Pool) Sweep() {
	p.limits.sweep()
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for _, g := range p.groups {
		if g.rejected != nil && !now.Before(g.rejected.until) {
			g.rejected = nil
			p.prune(g)
		}
		if g.link != nil && g.link.expired(now) {
			p.disconnect(g)
			p.prune(g)
		} else if g.link != nil {
			cache := &g.link.cache
			cache.mu.Lock()
			cache.expire(now)
			cache.mu.Unlock()
		}
	}
}

func (p *Pool) Close() {
	p.mu.Lock()
	p.closed = true
	p.cancel()
	for _, g := range p.groups {
		p.discard(g)
	}
	p.mu.Unlock()
	p.wg.Wait()
}
