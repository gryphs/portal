package monitor

import (
	"time"

	"portal/internal/inventory"
)

// FleetPoint describes reporting nodes, not the size of the inventory. CPU
// and memory are per-host averages. Traffic is the sum of rates in bytes/s.
type FleetPoint struct {
	At      time.Time `json:"at"`
	Samples int       `json:"samples"`
	CPU     float64   `json:"cpu"`
	Memory  float64   `json:"memory"`
	Rx      float64   `json:"rx"`
	Tx      float64   `json:"tx"`
}

const fleetSpan = 30 * time.Second

// Aggregate only accepts the server-filtered inventory for the authenticated
// principal. A new endpoint bound to a reused ID must never inherit history.
// Use at most one observation per host and interval, even on manual refresh.
func (m *Monitor) Aggregate(allowed []inventory.Host, now time.Time) []FleetPoint {
	end := now.UTC().Truncate(fleetSpan)
	start := end.Add(-time.Hour)
	points := make([]FleetPoint, int(time.Hour/fleetSpan)+1)
	for i := range points {
		points[i].At = start.Add(time.Duration(i) * fleetSpan)
	}
	for _, h := range allowed {
		if h.Disabled {
			continue
		}
		m.mu.Lock()
		e := m.entries[h.ID]
		if e != nil && e.revision == h.Revision {
			var used [int(time.Hour/fleetSpan) + 1]bool
			for i := len(e.history) - 1; i >= 0; i-- {
				p := e.history[i]
				if p.At.Before(start) || p.At.After(now) {
					continue
				}
				idx := int(p.At.Sub(start) / fleetSpan)
				if used[idx] {
					continue
				}
				used[idx] = true
				b := &points[idx]
				b.Samples++
				b.CPU += p.CPU
				b.Memory += p.Memory
				b.Rx += p.Rx
				b.Tx += p.Tx
			}
		}
		m.mu.Unlock()
	}
	first := len(points)
	for i := range points {
		b := &points[i]
		if b.Samples == 0 {
			continue
		}
		first = min(first, i)
		b.CPU /= float64(b.Samples)
		b.Memory /= float64(b.Samples)
	}
	// Keep internal gaps, so a chart cannot imply that data was collected
	// continuously while the hosts were unreachable.
	return points[first:]
}
