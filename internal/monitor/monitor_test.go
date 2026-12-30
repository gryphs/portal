package monitor

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"portal/internal/alerts"
	"portal/internal/identity"
	"portal/internal/inventory"
	"portal/internal/linux"
	"portal/internal/remote"
)

type failingSource struct {
	calls atomic.Int64
}

func (s *failingSource) List(identity.Access) ([]inventory.Host, error) {
	return []inventory.Host{{ID: "a", Revision: 1}}, nil
}
func (s *failingSource) Collect(context.Context, string, uint64, *linux.Snapshot) (linux.Snapshot, error) {
	s.calls.Add(1)
	return linux.Snapshot{}, remote.ErrAuth
}
func (s *failingSource) ProbeSecurity(context.Context, string, uint64) (linux.ProbeSample, error) {
	s.calls.Add(1)
	return linux.ProbeSample{}, remote.ErrAuth
}

func TestCoalesceAndBlock(t *testing.T) {
	source := &failingSource{}
	m, err := Start(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			state, err := m.Refresh(t.Context(), "a")
			if err != nil || state.Status != "blocked" || state.Reason != "credential" {
				t.Error(state, err)
			}
		})
	}
	wg.Wait()
	m.schedule(time.Now().Add(24 * time.Hour))
	if source.calls.Load() != 1 {
		t.Fatal("repeated rejected credential")
	}
	m.Upsert(inventory.Host{ID: "a", Revision: 2, Details: inventory.Details{Disabled: true}})
	if m.State("a").Status != "disabled" {
		t.Fatal("suspend")
	}
	m.Delete("a")
	if len(m.History("a")) != 0 {
		t.Fatal("history retained")
	}
}

func TestBoundedHistory(t *testing.T) {
	m := &Monitor{entries: map[string]*entry{"node": {id: "node"}}}
	e := m.entries["node"]
	for i := range 500 {
		m.active++
		e.done = make(chan struct{})
		m.finish(e, linux.Snapshot{Point: linux.Point{CPU: float64(i)}}, nil, time.Second)
	}
	h := m.History("node")
	if len(h) != HistoryLimit || h[0].CPU != 500-HistoryLimit || len(m.State("node").Trend) != 24 {
		t.Fatal("bad history")
	}
	m.active++
	e.done = make(chan struct{})
	m.finish(e, linux.Snapshot{}, remote.ErrTimeout, time.Second)
	if e.state.Status != "offline" || e.state.Current.CPU != 499 {
		t.Fatal("losing last known sample")
	}
}

func TestLocalPressureDoesNotCreateOfflineObservations(t *testing.T) {
	m := &Monitor{ctx: t.Context(), entries: map[string]*entry{"node": {id: "node"}}}
	e := m.entries["node"]
	finish := func(err error) alerts.Observation {
		m.active++
		e.done = make(chan struct{})
		e.state.Checking = true
		return m.finish(e, linux.Snapshot{Point: linux.Point{At: time.Now(), CPU: 20}}, err, 10*time.Millisecond)
	}
	finish(nil)
	last := e.state.Checked
	for _, cause := range []error{remote.ErrBusy, &remote.RateLimitError{RetryAfter: 12 * time.Second}} {
		before := time.Now()
		if o := finish(cause); !o.At.IsZero() || e.state.Status != "online" || e.state.Checked != last ||
			e.state.Checking || e.failures != 0 || !e.next.After(before) || len(e.history) != 1 {
			t.Fatal("local load polluted status or alert state", e.state)
		}
		if _, err := m.Refresh(t.Context(), "node"); !errors.Is(err, remote.ErrRateLimited) {
			t.Fatal("refresh ignored cooldown", err)
		}
	}
	finish(remote.ErrAuth)
	blocked := e.next
	if o := finish(remote.ErrBusy); !o.At.IsZero() || e.next != blocked || e.state.Status != "blocked" || e.failures != 1 {
		t.Fatal("pressure re-enabled a rejected credential")
	}
}
