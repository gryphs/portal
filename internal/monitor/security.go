package monitor

import (
	"context"
	"errors"
	"sort"
	"time"

	"portal/internal/alerts"
	"portal/internal/inventory"
	"portal/internal/linux"
	"portal/internal/remote"
	"portal/internal/security"
	"portal/internal/store"
)

const (
	maxProbes = 4
	// Leave room for interactive inspections in the pool's 16/s global
	// budget, even if a large fleet becomes eligible all at once.
	probesPerSecond = 10
	probeHistory    = 30
	manualCooldown  = 15 * time.Second
)

// The history is intentionally aggregate-only. IPs, account names and
// observations are confined to the latest report for this host generation.
type ProbeRecord struct {
	security.Summary
	Planes     []PlaneRecord `json:"planes,omitempty"`
	DurationMS int64         `json:"durationMs"`
	Manual     bool          `json:"manual"`
	Reason     string        `json:"reason,omitempty"`
}

// Keep the history projection independent of the detailed Plane type.
type PlaneRecord struct {
	ID string `json:"id"`
	security.Risk
}

type SecurityState struct {
	Interval    int                  `json:"intervalSeconds"`
	Checking    bool                 `json:"checking"`
	Stale       bool                 `json:"stale"`
	Reason      string               `json:"reason,omitempty"`
	Next        *time.Time           `json:"next,omitempty"`
	ManualAfter *time.Time           `json:"manualAfter,omitempty"`
	Latest      *security.Assessment `json:"latest,omitempty"`
	History     []ProbeRecord        `json:"history"`
}

// SecuritySummary deliberately excludes per-plane findings, check details
// and login records. The API only projects it for authorized operators.
type SecuritySummary struct {
	security.Summary
	Stale bool `json:"stale"`
}

func (e *entry) securityStale(now time.Time) bool {
	s := &e.security
	return s.latest != nil && (e.state.Status != "online" || s.reason != "" || now.Sub(s.latest.At) > 2*security.Interval)
}

func (m *Monitor) SecuritySummary(id string, rev uint64) *SecuritySummary {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, err := m.securityEntry(id, rev)
	if err != nil || e.security.latest == nil {
		return nil
	}
	return &SecuritySummary{Summary: e.security.latest.Summary, Stale: e.securityStale(time.Now())}
}

type securityState struct {
	engine            security.Evaluator
	next, manualAfter time.Time
	reason            string
	latest            *security.Assessment
	history           []ProbeRecord
	flight            *probeFlight
}

type probeFlight struct {
	done   chan struct{}
	cancel context.CancelFunc
	err    error
}

func (s *securityState) cancel() {
	if s.flight != nil {
		s.flight.cancel()
	}
}

// Only established online nodes are eligible. Let a due metric sample
// confirm reachability first. Protect the faster sampler's worker slots.
func (m *Monitor) scheduleProbes(now time.Time) {
	if m.ctx.Err() != nil || m.activeProbes >= maxProbes || m.probeStarts.TokensAt(now) < 1 {
		return
	}
	var due []*entry
	for _, e := range m.entries {
		if e.state.Status == "online" && e.done == nil && now.Before(e.next) &&
			e.security.flight == nil && !now.Before(e.security.next) {
			due = append(due, e)
		}
	}
	sort.Slice(due, func(i, j int) bool { return due[i].security.next.Before(due[j].security.next) })
	for _, e := range due[:min(len(due), maxProbes-m.activeProbes)] {
		if !m.probeStarts.AllowN(now, 1) {
			break
		}
		m.startProbe(e, nil)
	}
}

// Called with m.mu held. The caller that started a manual probe owns its
// cancellation. Extra waiters can cancel without stopping another session's
// work. An automatic probe is independent of every browser.
func (m *Monitor) startProbe(e *entry, owner context.Context) *probeFlight {
	ctx, cancel := context.WithTimeout(m.ctx, 25*time.Second)
	f := &probeFlight{done: make(chan struct{}), cancel: cancel}
	e.security.flight = f
	m.activeProbes++
	start := time.Now()
	if owner != nil {
		e.security.manualAfter = start.UTC().Add(manualCooldown)
	}
	m.wg.Go(func() {
		defer cancel()
		if owner != nil {
			stop := context.AfterFunc(owner, cancel)
			defer stop()
		}
		s, err := m.nodes.ProbeSecurity(ctx, e.id, e.revision)
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		var a *security.Assessment
		if err == nil {
			// Only this worker touches the evaluator. Do not hold the fleet
			// lock while checking potentially thousands of tasks.
			a = e.security.engine.Evaluate(s, time.Now().UTC())
		} else if !errors.Is(err, context.Canceled) && !errors.Is(err, remote.ErrBusy) && !errors.Is(err, remote.ErrRateLimited) {
			e.security.engine.Interrupted()
		}
		m.observe(m.finishProbe(e, f, a, err, owner != nil, time.Since(start)))
	})
	return f
}

func (m *Monitor) finishProbe(e *entry, f *probeFlight, a *security.Assessment, err error, manual bool, duration time.Duration) (observation alerts.Observation) {
	m.mu.Lock()
	defer m.mu.Unlock()
	defer close(f.done)
	m.activeProbes--
	if m.activeProbes == maxProbes-1 {
		m.notify()
	}
	s := &e.security
	s.flight = nil
	f.err = err
	if m.entries[e.id] != e || m.ctx.Err() != nil || e.state.Status == "blocked" || errors.Is(err, context.Canceled) {
		return
	}
	now := time.Now().UTC()
	var limited *remote.RateLimitError
	if errors.Is(err, remote.ErrBusy) || errors.As(err, &limited) {
		delay := remote.SamplePeriod
		if limited != nil {
			delay = max(delay, limited.RetryAfter)
		}
		s.next = now.Add(delay)
		if s.latest == nil {
			s.reason = "busy"
		}
		return
	}
	s.next = now.Add(security.Interval)
	r := ProbeRecord{Manual: manual, DurationMS: duration.Milliseconds()}
	if err == nil {
		s.latest = a
		s.reason = ""
		r.Summary = a.Summary
		r.Planes = make([]PlaneRecord, len(a.Planes))
		for i, plane := range a.Planes {
			r.Planes[i] = PlaneRecord{ID: plane.ID, Risk: plane.Risk}
		}
	} else {
		s.reason = probeReason(err)
		r.At, r.Reason, r.Level = now, s.reason, security.Unknown
		// If a re-authentication failed, stop both automatic streams.
		// A later explicit metric refresh can verify recovery.
		switch s.reason {
		case "host_key", "policy", "credential":
			e.state.Status, e.state.Reason, e.state.Checked = "blocked", s.reason, &now
			e.next = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
			observation = alerts.Observation{Host: e.id, Revision: e.revision, At: now, Status: "blocked", Reason: s.reason}
		}
	}
	if len(s.history) >= probeHistory {
		s.history = s.history[1:]
	}
	s.history = append(s.history, r)
	return observation
}

func probeReason(err error) string {
	switch {
	case errors.Is(err, linux.ErrUnsupported), errors.Is(err, linux.ErrMissing):
		return "missing"
	case errors.Is(err, linux.ErrPermission):
		return "denied"
	case errors.Is(err, linux.ErrTimeout):
		return "timeout"
	case errors.Is(err, linux.ErrTooLarge):
		return "format"
	}
	return reason(err)
}

func (m *Monitor) securityEntry(id string, rev uint64) (*entry, error) {
	e := m.entries[id]
	if e == nil {
		return nil, store.ErrNotFound
	}
	if rev == 0 || e.revision != rev {
		return nil, store.ErrConflict
	}
	if e.state.Status == "disabled" {
		return nil, inventory.ErrDisabled
	}
	return e, nil
}

func (m *Monitor) Security(id string, rev uint64) (SecurityState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, err := m.securityEntry(id, rev)
	if err != nil {
		return SecurityState{}, err
	}
	s := &e.security
	now := time.Now().UTC()
	out := SecurityState{
		Interval: int(security.Interval / time.Second), Checking: s.flight != nil,
		Reason: s.reason, Latest: s.latest, History: append([]ProbeRecord{}, s.history...),
	}
	if e.state.Status != "online" {
		out.Reason = e.state.Reason
		if out.Reason == "" {
			out.Reason = "pending"
		}
	} else if !out.Checking && !s.next.IsZero() {
		next := s.next
		out.Next = &next
	}
	if s.manualAfter.After(now) {
		next := s.manualAfter
		out.ManualAfter = &next
	}
	out.Stale = e.securityStale(now)
	return out, nil
}

// ProbeNow joins in-flight work and otherwise bypasses only the schedule,
// never host identity checks, independent admission limits or revocation.
func (m *Monitor) ProbeNow(ctx context.Context, id string, rev uint64) (SecurityState, error) {
	m.mu.Lock()
	f, err := m.manualProbe(ctx, id, rev)
	m.mu.Unlock()
	if err != nil {
		return SecurityState{}, err
	}
	select {
	case <-ctx.Done():
		return SecurityState{}, ctx.Err()
	case <-f.done:
	}
	if ctx.Err() != nil {
		return SecurityState{}, ctx.Err()
	}
	state, err := m.Security(id, rev)
	if err != nil {
		return SecurityState{}, err
	}
	if f.err != nil {
		return SecurityState{}, f.err
	}
	return state, nil
}

func (m *Monitor) manualProbe(ctx context.Context, id string, rev uint64) (*probeFlight, error) {
	if ctx.Err() != nil || m.ctx.Err() != nil {
		return nil, context.Canceled
	}
	e, err := m.securityEntry(id, rev)
	if err != nil {
		return nil, err
	}
	if e.state.Status == "blocked" {
		switch e.state.Reason {
		case "host_key":
			return nil, remote.ErrKey
		case "policy":
			return nil, remote.ErrForbidden
		default:
			return nil, remote.ErrAuth
		}
	}
	if f := e.security.flight; f != nil {
		return f, nil
	}
	if d := time.Until(e.security.manualAfter); d > 0 {
		return nil, &remote.RateLimitError{RetryAfter: d}
	}
	if m.activeProbes >= maxProbes {
		return nil, remote.ErrBusy
	}
	return m.startProbe(e, ctx), nil
}
