// Package monitor schedules bounded metric and security probes for each host.
// Opening more dashboards never multiplies SSH sampling.
package monitor

import (
	"context"
	"errors"
	"log/slog"
	"sort"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"portal/internal/alerts"
	"portal/internal/identity"
	"portal/internal/inventory"
	"portal/internal/linux"
	"portal/internal/remote"
	"portal/internal/store"
	"portal/internal/telemetry"
)

const (
	Interval     = 20 * time.Second
	HistoryLimit = 180
	maxWorkers   = 12
)

type State struct {
	Status     string          `json:"status"`
	Checked    *time.Time      `json:"checked,omitempty"`
	DurationMS int64           `json:"durationMs"`
	Reason     string          `json:"reason,omitempty"`
	Current    *linux.Snapshot `json:"current,omitempty"`
	Trend      []float64       `json:"trend"`
	Checking   bool            `json:"checking"`
}

type entry struct {
	id            string
	revision      uint64
	state         State
	history       []linux.Point
	series        telemetry.Series
	failures      int
	next          time.Time
	deferredUntil time.Time
	done          chan struct{}
	rechecking    bool
	security      securityState
}

type gateway interface {
	List(identity.Access) ([]inventory.Host, error)
	Collect(context.Context, string, uint64, *linux.Snapshot) (linux.Snapshot, error)
	ProbeSecurity(context.Context, string, uint64) (linux.ProbeSample, error)
}

type Monitor struct {
	nodes         gateway
	ctx           context.Context
	cancel        context.CancelFunc
	mu            sync.Mutex
	entries       map[string]*entry
	wg            sync.WaitGroup
	wake          chan struct{}
	active        int
	activeProbes  int
	probeStarts   *rate.Limiter
	db            *store.DB
	persistFailed bool
	alerts        *alerts.Service
}

func Start(parent context.Context, nodes gateway) (*Monitor, error) {
	return StartPersistent(parent, nodes, nil)
}

func (m *Monitor) Alerts() *alerts.Service { return m.alerts }

func (m *Monitor) Close() {
	m.mu.Lock()
	m.cancel()
	m.mu.Unlock()
	m.wg.Wait()
	m.checkpoint(time.Now().UTC())
}

func (m *Monitor) notify() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *Monitor) Upsert(h inventory.Host) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if prev := m.entries[h.ID]; prev != nil {
		if prev.revision >= h.Revision {
			return
		}
		prev.security.cancel()
	}
	e := &entry{id: h.ID, revision: h.Revision, state: State{Status: "pending", Trend: []float64{}}}
	if h.Disabled {
		e.state.Status = "disabled"
	}
	if m.alerts != nil {
		m.alerts.Bind(h.ID, h.Revision, h.Disabled)
	}
	m.entries[h.ID] = e
	m.notify()
}

func (m *Monitor) Delete(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.entries[id]; e != nil {
		e.security.cancel()
	}
	delete(m.entries, id)
	if m.alerts != nil {
		m.alerts.Delete(id)
	}
}

func (m *Monitor) run() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-ticker.C:
		case <-m.wake:
		}
		m.schedule(time.Now())
	}
}

func (m *Monitor) schedule(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scheduleProbes(now)
	due := make([]*entry, 0)
	for _, e := range m.entries {
		if e.done == nil && e.state.Status != "disabled" && !now.Before(e.next) {
			due = append(due, e)
		}
	}
	sort.Slice(due, func(i, j int) bool { return due[i].next.Before(due[j].next) })
	for _, e := range due {
		if m.active >= maxWorkers || m.ctx.Err() != nil {
			return
		}
		m.start(e)
	}
}

// start is always called with mu held.
func (m *Monitor) start(e *entry) {
	m.active++
	e.done = make(chan struct{})
	e.rechecking = e.state.Status == "blocked"
	e.state.Checking = true
	prev := e.state.Current
	m.wg.Go(func() {
		started := time.Now()
		ctx, cancel := context.WithTimeout(m.ctx, 15*time.Second)
		defer cancel()
		snap, err := m.nodes.Collect(ctx, e.id, e.revision, prev)
		observation := m.finish(e, snap, err, time.Since(started))
		m.observe(observation)
	})
}

func (m *Monitor) observe(o alerts.Observation) {
	if m.alerts != nil && !o.At.IsZero() {
		if err := m.alerts.Observe(o); err != nil {
			slog.Error("failed to persist alert transition")
		}
	}
}

func reason(err error) string {
	switch {
	case errors.Is(err, remote.ErrKey), errors.Is(err, remote.ErrWeakKey):
		return "host_key"
	case errors.Is(err, remote.ErrCredential), errors.Is(err, remote.ErrAuth):
		return "credential"
	case errors.Is(err, remote.ErrForbidden):
		return "policy"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, remote.ErrTimeout):
		return "timeout"
	case errors.Is(err, remote.ErrBusy):
		return "busy"
	case errors.Is(err, linux.ErrFormat), errors.Is(err, remote.ErrLimit):
		return "format"
	default:
		return "unreachable"
	}
}

func (m *Monitor) finish(e *entry, snap linux.Snapshot, err error, duration time.Duration) alerts.Observation {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.active--
	now := time.Now().UTC()
	e.state.Checking = false
	close(e.done)
	e.done = nil
	if m.entries[e.id] != e || m.ctx != nil && m.ctx.Err() != nil {
		return alerts.Observation{}
	}
	// A slower in-flight metric from before a probe discovered a rejected
	// identity cannot unblock the host. Only an explicit refresh can.
	if e.state.Status == "blocked" && !e.rechecking {
		return alerts.Observation{}
	}
	// Admission pressure is local. Preserve the last observation, backoff
	// and alert streaks, and never re-enable a blocked node automatically.
	var limited *remote.RateLimitError
	if errors.Is(err, remote.ErrBusy) || errors.As(err, &limited) {
		delay := remote.SamplePeriod
		if limited != nil {
			delay = max(delay, limited.RetryAfter)
		}
		e.deferredUntil = now.Add(delay)
		if e.state.Status != "blocked" {
			e.next = e.deferredUntil
		}
		return alerts.Observation{}
	}
	e.deferredUntil = time.Time{}
	e.state.Checked = &now
	e.state.DurationMS = duration.Milliseconds()
	observed := alerts.Observation{Host: e.id, Revision: e.revision, At: now, Status: "online", CPU: snap.CPU, Memory: snap.Memory, Disk: snap.Disk, DiskKnown: snap.Root.Total > 0}
	if err != nil {
		e.state.Status = "offline"
		e.state.Reason = reason(err)
		e.failures++
		e.next = now.Add(Interval << min(e.failures-1, 4))
		switch e.state.Reason {
		case "host_key", "credential", "policy":
			// A changed identity or rejected credential requires human
			// intervention. Do not retry a rejected password in a loop.
			e.state.Status = "blocked"
			e.security.cancel()
			e.next = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
		}
		observed.Status = e.state.Status
		observed.Reason = e.state.Reason
		return observed
	}
	e.failures = 0
	if e.rechecking {
		e.security.next = time.Time{}
		e.security.reason = "pending"
	}
	e.next = now.Add(Interval)
	e.state.Status = "online"
	e.state.Reason = ""
	e.state.Current = &snap
	e.series.Add(snap.Point)
	if len(e.history) >= HistoryLimit {
		copy(e.history, e.history[1:])
		e.history = e.history[:HistoryLimit-1]
	}
	e.history = append(e.history, snap.Point)
	trend := make([]float64, 0, min(24, len(e.history)))
	for _, p := range e.history[max(0, len(e.history)-24):] {
		trend = append(trend, p.CPU)
	}
	e.state.Trend = trend
	if !now.Before(e.security.next) {
		m.notify()
	}
	return observed
}

// Refresh coalesces requests. An explicit refresh may recheck a blocked
// node, but no more than once in ten seconds.
func (m *Monitor) Refresh(ctx context.Context, id string) (State, error) {
	m.mu.Lock()
	e := m.entries[id]
	if e == nil {
		m.mu.Unlock()
		return State{}, store.ErrNotFound
	}
	if e.state.Status == "disabled" {
		m.mu.Unlock()
		return State{}, inventory.ErrDisabled
	}
	if e.done == nil {
		if delay := time.Until(e.deferredUntil); delay > 0 {
			m.mu.Unlock()
			return State{}, &remote.RateLimitError{RetryAfter: delay}
		}
		window := remote.SamplePeriod
		if e.state.Status == "blocked" {
			window = 10 * time.Second
		}
		if e.state.Checked != nil && time.Since(*e.state.Checked) < window {
			out := e.state
			m.mu.Unlock()
			return out, nil
		}
		if m.active >= maxWorkers || m.ctx.Err() != nil {
			m.mu.Unlock()
			return State{}, remote.ErrBusy
		}
		m.start(e)
	}
	done := e.done
	m.mu.Unlock()
	select {
	case <-ctx.Done():
		return State{}, ctx.Err()
	case <-done:
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.entries[id] != e {
			return State{}, store.ErrConflict
		}
		if delay := time.Until(e.deferredUntil); delay > 0 {
			return State{}, &remote.RateLimitError{RetryAfter: delay}
		}
		return e.state, nil
	}
}

func (m *Monitor) State(id string) State {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.entries[id]; e != nil {
		return e.state
	}
	return State{Status: "pending", Trend: []float64{}}
}

func (m *Monitor) History(id string) []linux.Point {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.entries[id]; e != nil {
		return append([]linux.Point{}, e.history...)
	}
	return []linux.Point{}
}
