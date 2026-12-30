package remote

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

var ErrRateLimited = errors.New("SSH resource rate limit")

type RateLimitError struct{ RetryAfter time.Duration }

func (e *RateLimitError) Error() string { return ErrRateLimited.Error() }
func (e *RateLimitError) Unwrap() error { return ErrRateLimited }

func (e *RateLimitError) Seconds() int {
	return max(1, int(math.Ceil(e.RetryAfter.Seconds())))
}

const (
	SamplePeriod = 5 * time.Second

	// SFTP budgets are shared by both directions, including verification.
	HostBytesPerSecond  = 16 << 20
	TotalBytesPerSecond = 64 << 20
	maxBudgetKeys       = 2048
	budgetTTL           = 2 * time.Minute
)

type activity uint8

const (
	dialSSH activity = iota
	testSSH
	sample
	query
	inspect
	scan
	control
	fileWrite
	fileTransfer
	webTool
	activities
)

type rule struct {
	perHost, total rate.Limit
	burst, peak    int
	concurrent     int
	global         int
}

// The web gate counts authorized HTTP requests per account before decoding.
// Endpoint limits only count real work, not cache hits or coalesced waiters.
// Bulk transfers and expensive scans stay out of the sampling budget.
// Zero concurrency caps mean the regular Pool lease limits apply.
var rules = [activities]rule{
	// Host and global refill rates, bursts, then concurrency caps.
	dialSSH:      {1, 16, 6, 24, 0, 0},
	testSSH:      {rate.Every(5 * time.Second), 4, 4, 8, 0, 4},
	sample:       {rate.Every(SamplePeriod), 12, 1, 12, 1, 12},
	query:        {4, 64, 10, 96, 0, 0},
	inspect:      {1, 16, 6, 24, 0, 0},
	scan:         {rate.Every(15 * time.Second), 1, 3, 4, 1, 4},
	control:      {rate.Every(3 * time.Second), 4, 2, 8, 1, 8},
	fileWrite:    {2, 16, 6, 32, 1, 16},
	fileTransfer: {8, 32, 52, 80, 2, 8},
	webTool:      {32, 128, 96, 256, 12, 64},
}

type budget struct {
	buckets   [activities]*rate.Limiter
	active    [activities]int
	stream    *rate.Limiter
	last      time.Time
	scanAfter time.Time
}

// Endpoint keys are normalized address:port, independent of the SSH login,
// node revision and transport lifetime. Account keys have a separate prefix.
type limits struct {
	mu     sync.Mutex
	now    func() time.Time
	hosts  map[string]*budget
	total  budget
	denied uint64
	busy   uint64
}

func newLimits() *limits {
	return &limits{
		now: time.Now, hosts: make(map[string]*budget),
		total: budget{stream: rate.NewLimiter(TotalBytesPerSecond, 2<<20)},
	}
}

type permit struct {
	limits *limits
	host   *budget
	kind   activity
}

func (l *limits) admit(key string, kind activity) (*permit, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if kind >= activities || key == "" {
		return nil, ErrTarget
	}
	h := l.hosts[key]
	if h == nil {
		if len(l.hosts) >= maxBudgetKeys {
			l.denied++
			return nil, &RateLimitError{RetryAfter: 5 * time.Second}
		}
		h = &budget{}
	}
	r := rules[kind]
	if kind == scan && now.Before(h.scanAfter) {
		l.denied++
		return nil, &RateLimitError{RetryAfter: h.scanAfter.Sub(now)}
	}
	if r.concurrent > 0 && h.active[kind] >= r.concurrent || r.global > 0 && l.total.active[kind] >= r.global {
		l.busy++
		return nil, ErrBusy
	}
	if h.buckets[kind] == nil {
		h.buckets[kind] = rate.NewLimiter(r.perHost, r.burst)
	}
	if l.total.buckets[kind] == nil {
		l.total.buckets[kind] = rate.NewLimiter(r.total, r.peak)
	}
	// Check both buckets under the same lock before spending either. A hot
	// endpoint cannot consume global tokens with already-rejected requests.
	local, global := h.buckets[kind], l.total.buckets[kind]
	delay := max((1-local.TokensAt(now))/float64(r.perHost), (1-global.TokensAt(now))/float64(r.total))
	if delay > 0 {
		l.denied++
		return nil, &RateLimitError{RetryAfter: time.Duration(math.Ceil(delay * float64(time.Second)))}
	}
	local.AllowN(now, 1)
	global.AllowN(now, 1)
	// Only admitted work may allocate a lasting key. In particular, a
	// series of globally throttled registration probes cannot fill the map.
	if l.hosts[key] == nil {
		if kind != webTool {
			h.stream = rate.NewLimiter(HostBytesPerSecond, 512<<10)
		}
		l.hosts[key] = h
	}
	h.last = now
	h.active[kind]++
	l.total.active[kind]++
	return &permit{limits: l, host: h, kind: kind}, nil
}

// Closing an SSH channel does not guarantee that the remote process has
// stopped. Keep this endpoint's scan slot unavailable for the remote timeout
// window if we lost the exit status. The executing scan still owns its
// permit, so the endpoint budget cannot be swept while recording this.
func (l *limits) deferScan(key string, delay time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if h := l.hosts[key]; h != nil {
		h.scanAfter = l.now().Add(delay)
	}
}

// BeginToolRequest is separate from network work. It bounds body decoding,
// cached output rendering and audit activity across tabs and sessions.
func (p *Pool) BeginToolRequest(account string) (func(), error) {
	if account == "" {
		return nil, ErrTarget
	}
	slot, err := p.limits.admit("account/"+account, webTool)
	if err != nil {
		return nil, err
	}
	return slot.release, nil
}

func (p *permit) release() {
	l := p.limits
	l.mu.Lock()
	defer l.mu.Unlock()
	p.host.active[p.kind]--
	l.total.active[p.kind]--
	p.host.last = l.now()
}

func (l *limits) sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for key, host := range l.hosts {
		if now.Sub(host.last) >= budgetTTL && host.active == [activities]int{} {
			delete(l.hosts, key)
		}
	}
}

// File data uses backpressure instead of failing halfway through publication.
// Each chunk fits both bursts. A canceled operation promptly leaves the queue.
func (p *permit) wait(ctx context.Context, bytes int) error {
	for _, limiter := range []*rate.Limiter{p.host.stream, p.limits.total.stream} {
		if err := limiter.WaitN(ctx, bytes); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return ErrTimeout
		}
	}
	return nil
}

// checkEndpoint gates discovery and credential checks separately from
// registered workloads. These never borrow an already authenticated link.
func (p *Pool) checkEndpoint(ctx context.Context, ep Endpoint, fn func(context.Context, Endpoint) error) error {
	ep, err := ep.Normalize()
	if err != nil {
		return err
	}
	slot, err := p.limits.admit(ep.Network(), testSSH)
	if err != nil {
		return err
	}
	defer slot.release()
	live, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(p.ctx, cancel)
	defer stop()
	if p.ctx.Err() != nil || live.Err() != nil {
		return context.Canceled
	}
	return fn(live, ep)
}

func (p *Pool) Probe(ctx context.Context, ep Endpoint) (KeyInfo, error) {
	var key KeyInfo
	err := p.checkEndpoint(ctx, ep, func(live context.Context, ep Endpoint) error {
		var err error
		key, err = p.dialer.probe(live, ep)
		return err
	})
	return key, err
}

func (p *Pool) Verify(ctx context.Context, ep Endpoint, pin string, cred Credential) (*KeyInfo, error) {
	var key *KeyInfo
	err := p.checkEndpoint(ctx, ep, func(live context.Context, ep Endpoint) error {
		conn, err := p.dialer.dial(live, ep, pin, cred)
		if err != nil {
			return err
		}
		conn.Close()
		key = conn.LoginKey
		return nil
	})
	return key, err
}
