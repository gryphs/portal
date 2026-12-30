package monitor

import (
	"context"
	"log/slog"
	"time"

	"golang.org/x/time/rate"

	"portal/internal/alerts"
	"portal/internal/identity"
	"portal/internal/inventory"
	"portal/internal/store"
	"portal/internal/telemetry"
)

// StartPersistent restores only the authorized node revision's rollups.
// Short, high-resolution samples remain memory-only.
func StartPersistent(parent context.Context, nodes gateway, db *store.DB) (*Monitor, error) {
	list, err := nodes.List(identity.Access{Role: identity.Admin})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	m := &Monitor{ctx: ctx, cancel: cancel, nodes: nodes, entries: make(map[string]*entry), wake: make(chan struct{}, 1), db: db}
	m.probeStarts = rate.NewLimiter(probesPerSecond, probesPerSecond)
	if db != nil {
		m.alerts, err = alerts.New(db)
		if err != nil {
			cancel()
			return nil, err
		}
	}
	for _, h := range list {
		m.Upsert(h)
	}
	if db != nil {
		now := time.Now().UTC()
		err := db.View(func(tx *store.Tx) error {
			for _, e := range m.entries {
				series, err := telemetry.Load(tx, e.id, e.revision, now)
				if err != nil {
					return err
				}
				e.series = series
			}
			return nil
		})
		if err != nil {
			cancel()
			return nil, err
		}
		m.wg.Go(m.checkpoints)
	}
	m.wg.Go(m.run)
	return m, nil
}

type batchItem struct {
	source *entry
	edits  []telemetry.Change
}

func (m *Monitor) checkpoints() {
	// Align to five-minute boundaries. Avoid a separate database
	// transaction per host or per observation.
	for {
		now := time.Now()
		step := telemetry.Fine
		timer := time.NewTimer(now.Truncate(step).Add(step).Sub(now))
		select {
		case <-m.ctx.Done():
			timer.Stop()
			return
		case t := <-timer.C:
			m.checkpoint(t)
		}
	}
}

func (m *Monitor) checkpoint(t time.Time) {
	if m.db == nil {
		return
	}
	err := m.flush(t)
	m.mu.Lock()
	m.persistFailed = err != nil
	m.mu.Unlock()
	if err != nil {
		// Keep the dirty generations in memory for the next checkpoint. Avoid
		// emitting anything from a user-controlled record or an OS path.
		slog.Error("failed to persist monitoring history, will retry")
	}
}

func (m *Monitor) flush(now time.Time) error {
	m.mu.Lock()
	var edits []batchItem
	for _, e := range m.entries {
		e.series.Trim(now)
		if changes := e.series.Changes(e.revision); len(changes) > 0 {
			edits = append(edits, batchItem{source: e, edits: changes})
		}
	}
	m.mu.Unlock()
	for len(edits) > 0 {
		n := min(len(edits), 64)
		batch := edits[:n]
		if err := m.db.Update(func(tx *store.Tx) error {
			for _, item := range batch {
				e := item.source
				if !tx.Has(store.Hosts, e.id) {
					continue
				}
				h, err := store.Get[inventory.Host](tx, store.Hosts, e.id)
				if err != nil {
					return err
				}
				if h.Revision != e.revision {
					continue
				}
				if err := telemetry.Write(tx, e.id, item.edits); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		m.mu.Lock()
		for _, item := range batch {
			item.source.series.Committed(item.edits)
		}
		m.mu.Unlock()
		edits = edits[n:]
	}
	return nil
}

func (m *Monitor) PersistenceFailed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.persistFailed
}
