package monitor

import (
	"path/filepath"
	"testing"
	"time"

	"portal/internal/alerts"
	"portal/internal/inventory"
	"portal/internal/linux"
	"portal/internal/store"
	"portal/internal/telemetry"
	"portal/internal/vault"
)

func TestCheckpointGuardsRevisionAndRestores(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "portal.db")
	key := vault.RandomKey()
	if err := store.Init(path, key, func(tx *store.Tx) error { return tx.Put(store.Hosts, "a", inventory.Host{ID: "a", Revision: 1}) }); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	m, err := StartPersistent(t.Context(), &failingSource{}, db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(20 * time.Second)
	m.mu.Lock()
	m.entries["a"].series.Add(linux.Point{At: now, CPU: 55})
	m.mu.Unlock()
	m.Close()
	if m.PersistenceFailed() {
		t.Fatal("failed to persist")
	}
	resumed, err := StartPersistent(t.Context(), &failingSource{}, db)
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.Close()
	seen := 0
	resumed.mu.Lock()
	resumed.entries["a"].series.Each(telemetry.Fine, now.Add(-time.Hour), now, func(p linux.Point, n int) {
		if p.CPU == 55 && n == 1 {
			seen++
		}
	})
	resumed.entries["a"].series.Add(linux.Point{At: now.Add(20 * time.Second), CPU: 88})
	resumed.mu.Unlock()
	if seen != 1 {
		t.Fatal("did not restore")
	}
	if err := db.Update(func(tx *store.Tx) error {
		if err := alerts.Purge(tx, "a"); err != nil {
			return err
		}
		if err := telemetry.Purge(tx, "a"); err != nil {
			return err
		}
		return tx.Put(store.Hosts, "a", inventory.Host{ID: "a", Revision: 2})
	}); err != nil {
		t.Fatal(err)
	}
	if err := resumed.flush(now); err != nil {
		t.Fatal(err)
	}
	rows, err := store.List[any](db, store.Settings)
	if err != nil || len(rows) != 0 {
		t.Fatal("stale worker republished an obsolete revision", err, len(rows))
	}
}
