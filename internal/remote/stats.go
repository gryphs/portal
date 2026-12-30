package remote

// Stats is an aggregate snapshot for administrators. It contains no endpoint,
// credential, user, command, path, or response data. Counters live as long
// as the pool, including when individual transports have been evicted.
type Stats struct {
	Active      int    `json:"active"` // Includes interactive leases.
	PerHost     int    `json:"perHost"`
	InUse       int    `json:"inUse"` // Authenticated tool transports only.
	Idle        int    `json:"idle"`
	Reused      uint64 `json:"reused"`
	CacheHits   uint64 `json:"cacheHits"`
	Coalesced   uint64 `json:"coalesced"`
	RateLimited uint64 `json:"rateLimited"`
	Busy        uint64 `json:"busy"`
	HostMiB     int    `json:"hostMiB"`
	TotalMiB    int    `json:"totalMiB"`
}

// Stats performs no SSH requests and does not keep idle links alive.
func (p *Pool) Stats() Stats {
	p.mu.Lock()
	s := Stats{
		Active: p.active, PerHost: MaxPerHost, Idle: p.idle, Reused: p.reused, Busy: p.busy,
		CacheHits: p.hits.Load(), Coalesced: p.merged.Load(),
		HostMiB: HostBytesPerSecond >> 20, TotalMiB: TotalBytesPerSecond >> 20,
	}
	for _, g := range p.groups {
		if l := g.link; l != nil && l.conn != nil && l.users > 0 {
			s.InUse++
		}
	}
	p.mu.Unlock()
	p.limits.mu.Lock()
	s.RateLimited = p.limits.denied
	s.Busy += p.limits.busy
	p.limits.mu.Unlock()
	return s
}
