package remote

import (
	"bytes"
	"context"
	"sync"
	"time"

	"portal/internal/linux"
)

const (
	maxCachedBytes = 512 << 10 // per live SSH transport
	maxEntries     = 16
)

// A response never outlives its authenticated transport. Only the small,
// short-lived allowlist in linux.Command.Prepare may use this cache.
type responses struct {
	mu      sync.Mutex
	writing bool
	size    int
	entries map[linux.Command]entry
	reads   map[linux.Command]*read
}

type entry struct {
	data    []byte
	expires time.Time
}

// read remains provisional until a caller successfully parses the output.
// One caller leaving cannot cancel another caller's copy of the same read.
type read struct {
	key     linux.Command
	cancel  context.CancelFunc
	done    chan struct{}
	waiters int
	entry
	err error
}

func (c *responses) expire(now time.Time) {
	for key, e := range c.entries {
		if !now.Before(e.expires) {
			delete(c.entries, key)
			c.size -= len(e.data)
		}
	}
}

// Forget in-flight identities too. A read begun before the write may still
// finish for its original callers, but cannot repopulate the new cache.
func (c *responses) invalidate(writing bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writing = writing
	c.size = 0
	clear(c.entries)
	clear(c.reads)
}

func (l *link) query(ctx context.Context, key linux.Command, plan linux.Plan) ([]byte, *read, error) {
	if plan.Access != linux.Read || plan.Change != (linux.Change{}) || plan.CacheTTL <= 0 {
		return nil, nil, linux.ErrProtected
	}
	c := &l.cache
	c.mu.Lock()
	if c.writing {
		c.mu.Unlock()
		data, err := l.execute(ctx, plan)
		return data, nil, err
	}
	now := time.Now()
	c.expire(now)
	if e, ok := c.entries[key]; ok {
		l.pool.hits.Add(1)
		c.mu.Unlock()
		return bytes.Clone(e.data), nil, nil
	}
	r := c.reads[key]
	if r != nil {
		// The first consumer can still be parsing or doing other work
		// after SSH has finished. Its lifetime must not extend the TTL.
		select {
		case <-r.done:
			if r.err != nil || !now.Before(r.expires) {
				r = nil
			}
		default:
		}
	}
	if r == nil {
		if c.reads == nil {
			c.reads = make(map[linux.Command]*read)
		}
		live, cancel := context.WithCancel(l.ctx)
		r = &read{key: key, cancel: cancel, done: make(chan struct{})}
		c.reads[key] = r
		go func() {
			defer close(r.done)
			defer cancel()
			r.data, r.err = l.execute(live, plan)
			r.expires = time.Now().Add(plan.CacheTTL)
		}()
	} else {
		l.pool.merged.Add(1)
	}
	r.waiters++
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		c.finish(r, false)
		return nil, nil, ctx.Err()
	case <-r.done:
	}
	if r.err != nil {
		c.finish(r, false)
		return nil, nil, r.err
	}
	return bytes.Clone(r.data), r, nil
}

func (c *responses) finish(r *read, success bool) {
	if r == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	r.waiters--
	if r.waiters == 0 {
		r.cancel()
	}
	if c.reads[r.key] != r || !success && r.waiters > 0 {
		return
	}
	delete(c.reads, r.key)
	if !success || len(r.data) > maxCachedBytes || !time.Now().Before(r.expires) {
		return
	}
	if c.entries == nil {
		c.entries = make(map[linux.Command]entry)
	}
	for len(c.entries) >= maxEntries || c.size+len(r.data) > maxCachedBytes {
		var oldest linux.Command
		var expires time.Time
		for k, e := range c.entries {
			if expires.IsZero() || e.expires.Before(expires) {
				oldest, expires = k, e.expires
			}
		}
		c.size -= len(c.entries[oldest].data)
		delete(c.entries, oldest)
	}
	// A bytes.Buffer may have grown well past len. Retain exactly the
	// bytes accounted against the budget, with no caller-owned aliases.
	c.entries[r.key] = entry{data: bytes.Clone(r.data), expires: r.expires}
	c.size += len(r.data)
}
