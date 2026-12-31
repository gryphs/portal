package api

import (
	"context"
	"slices"
	"sync"
	"time"

	"portal/internal/identity"
	"portal/internal/inventory"
	"portal/internal/linux"
	"portal/internal/remote"
)

const (
	diskTTL          = 30 * time.Minute
	diskSessionLimit = 8 << 20
	diskCacheLimit   = 64 << 20
)

type diskKey struct {
	login, host string
	revision    uint64
}

type diskScan struct {
	Path    string `json:"path"`
	Kind    string `json:"kind"`
	MinMiB  int    `json:"minMiB"`
	Session string `json:"session"`
}

type diskResult struct {
	linux.DiskReport
	Kind    string    `json:"kind"`
	MinMiB  int       `json:"minMiB"`
	Checked time.Time `json:"checked"`
	Expires time.Time `json:"expires"`
}

type diskSession struct {
	login   context.Context
	results []diskResult
	size    int
}

type diskCache struct {
	mu       sync.Mutex
	sessions map[diskKey]*diskSession
	size     int
}

func (c *diskCache) drop(key diskKey) {
	c.size -= c.sessions[key].size
	delete(c.sessions, key)
}

func (c *diskCache) live(key diskKey, now time.Time) *diskSession {
	s := c.sessions[key]
	if s != nil && (s.login.Err() != nil || !now.Before(s.results[0].Expires)) {
		c.drop(key)
		return nil
	}
	return s
}

func (c *diskCache) clean() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for key := range c.sessions {
		c.live(key, now)
	}
}

// Reports are immutable. Never hold the cache lock while returning JSON or
// waiting for a node. Reading a result does not move the session deadline.
func (c *diskCache) read(key diskKey, now time.Time) []diskResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.live(key, now); s != nil {
		return slices.Clone(s.results)
	}
	return []diskResult{}
}

func (r diskResult) size() int {
	// Include the retained paths and reserve space for slice capacities,
	// report metadata and the session index, even for empty directories.
	n := 1024 + len(r.Path) + cap(r.Items)*32
	for _, item := range r.Items {
		n += len(item.Path)
	}
	return n
}

func (c *diskCache) save(key diskKey, login context.Context, a diskScan, report linux.DiskReport, now time.Time) diskResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.live(key, now)
	if s != nil && a.Session == "refresh" {
		c.drop(key)
		s = nil
	}
	result := diskResult{report, a.Kind, a.MinMiB, now, now.Add(diskTTL)}
	if s == nil {
		if c.sessions == nil {
			c.sessions = make(map[diskKey]*diskSession)
		}
		s = &diskSession{login: login}
		c.sessions[key] = s
	} else {
		result.Expires = s.results[0].Expires
	}
	size := result.size()
	s.results = append(s.results, result)
	s.size += size
	c.size += size
	// A scan returns at most 100 paths of up to 4096 bytes each. Bound
	// exceptional long-path workloads and the total across all logins.
	for s.size > diskSessionLimit {
		n := s.results[0].size()
		s.size -= n
		c.size -= n
		s.results = slices.Delete(s.results, 0, 1)
	}
	for c.size > diskCacheLimit {
		var oldest diskKey
		for k, other := range c.sessions {
			if k != key && (c.sessions[oldest] == nil || other.results[0].Expires.Before(c.sessions[oldest].results[0].Expires)) {
				oldest = k
			}
		}
		c.drop(oldest)
	}
	return result
}

func (s *Server) diskSession(q *request) (any, error) {
	h, err := s.toolHost(q, true)
	if err != nil {
		return nil, err
	}
	return s.disks.read(diskKey{q.session.ID, h.ID, h.Revision}, time.Now()), nil
}

func (s *Server) disk(q *request) (any, error) {
	a, err := decode[diskScan](q)
	if err != nil {
		return nil, err
	}
	if !linux.ValidPath(a.Path) || a.Kind != "usage" && a.Kind != "large" ||
		a.Session != "" && a.Session != "reuse" && a.Session != "refresh" {
		return nil, errInput
	}
	if a.Kind == "usage" {
		a.MinMiB = 0
	}
	// Keep the original, uncached API for callers requesting a live scan.
	h, err := s.toolHost(q, a.Session != "")
	if err != nil {
		return nil, err
	}
	key := diskKey{q.session.ID, h.ID, h.Revision}
	var result any
	// Serialize the lookup, remote work and publication with manual refresh.
	err = s.exclusive("scan:"+h.ID, func() error {
		if a.Session == "reuse" {
			for _, r := range s.disks.read(key, time.Now()) {
				if r.Path == a.Path && r.Kind == a.Kind && r.MinMiB == a.MinMiB {
					result = r
					return nil
				}
			}
		}
		op := operation{access: linux.Read, action: "disk." + a.Kind, resource: a.Path}
		value, err := s.execute(q, op, func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			if a.Kind == "usage" {
				return linux.DiskUsage(c, a.Path)
			}
			return linux.LargeFiles(c, a.Path, a.MinMiB)
		})
		if err != nil {
			return err
		}
		if q.session.Context.Err() != nil {
			return identity.ErrExpired
		}
		if err := q.ctx().Err(); err != nil {
			return err
		}
		result = value
		if a.Session != "" {
			result = s.disks.save(key, q.session.Context, a, value.(linux.DiskReport), time.Now())
		}
		return nil
	})
	return result, err
}
