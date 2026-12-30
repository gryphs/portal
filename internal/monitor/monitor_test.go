package monitor

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
func (s *failingSource) Tools(context.Context, string, uint64, linux.Change, remote.Work) error {
	s.calls.Add(1)
	return remote.ErrAuth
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
