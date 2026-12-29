package telemetry

import (
	"path/filepath"
	"testing"
	"time"

	"portal/internal/linux"
	"portal/internal/store"
	"portal/internal/vault"
)

func testDB(t *testing.T) *store.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state", "portal.db")
	key := vault.RandomKey()
	if err := store.Init(path, key, nil); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestSegmentRingAcrossWeeks(t *testing.T) {
	db := testDB(t)
	now := time.Date(2026, 1, 7, 10, 13, 35, 0, time.UTC)
	s := Series{}
	for at := now.Add(-15 * Day); !at.After(now); at = at.Add(sampleInterval) {
		s.Add(linux.Point{At: at, CPU: 41, Memory: 83, Disk: 77, Rx: 901, Tx: 23})
		s.Add(linux.Point{At: at.Add(time.Second), CPU: 99})
	}
	s.Trim(now)
	check := func(s *Series, step time.Duration, expected int) {
		t.Helper()
		points := map[time.Time]bool{}
		s.Each(step, now.Add(-15*Day), now, func(p linux.Point, count int) {
			if points[p.At] || !p.At.Equal(p.At.Truncate(step)) {
				t.Fatal("duplicate/unaligned", p)
			}
			if p.CPU != 41 || p.Memory != 83 || p.Disk != 77 || p.Rx != 901 || p.Tx != 23 {
				t.Fatal("weighted extra samples", p)
			}
			points[p.At] = true
			if !p.At.Equal(now.Truncate(step)) && count != int(step/sampleInterval) {
				t.Fatal(count, p)
			}
		})
		if len(points) != expected {
			t.Fatal(len(points), expected)
		}
	}
	check(&s, Fine, 289)
	check(&s, Coarse, 169)
	changes := s.Changes(2)
	if len(changes) != slots {
		t.Fatal("unexpected ring size", len(changes))
	}
	if err := db.Update(func(tx *store.Tx) error { return Write(tx, "node", changes) }); err != nil {
		t.Fatal(err)
	}
	s.Committed(changes)
	if len(s.Changes(2)) != 0 {
		t.Fatal("rewriting unchanged data")
	}
	if err := db.View(func(tx *store.Tx) error {
		loaded, err := Load(tx, "node", 2, now)
		if err != nil {
			return err
		}
		check(&loaded, Fine, 289)
		check(&loaded, Coarse, 169)
		loaded.Trim(now.Add(8 * Day))
		check(&loaded, Fine, 0)
		check(&loaded, Coarse, 0)
		wrong, err := Load(tx, "node", 3, now)
		if err != nil {
			return err
		}
		check(&wrong, Fine, 0)
		check(&wrong, Coarse, 0)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *store.Tx) error { return Purge(tx, "node") }); err != nil {
		t.Fatal(err)
	}
	rows, err := store.List[segment](db, store.Settings)
	if err != nil || len(rows) != 0 {
		t.Fatal(err, len(rows))
	}
}

func TestSnapshotIsolationAndRetry(t *testing.T) {
	s := Series{}
	t0 := time.Date(2026, 5, 21, 5, 2, 0, 0, time.UTC)
	s.Add(linux.Point{At: t0, CPU: 22})
	changes := s.Changes(4)
	s.Add(linux.Point{At: t0.Add(sampleInterval), CPU: 98})
	if len(changes) != 2 || changes[0].value.Bins[0].Totals[0] != 22 {
		t.Fatal("snapshot aliased live storage")
	}
	s.Committed(changes)
	if len(s.Changes(4)) != 2 {
		t.Fatal("newer update lost during sync")
	}
	s.Each(Fine, t0.Truncate(Fine), t0.Add(time.Minute), func(p linux.Point, count int) {
		if count != 2 || p.CPU != 60 {
			t.Fatal(p, count)
		}
	})
	// Only the two live segments need rewriting.
	s.Committed(s.Changes(4))
	s.Add(linux.Point{At: t0.Add(2 * time.Hour), CPU: 5})
	if len(s.Changes(4)) != 2 {
		t.Fatal("unrelated segments rewritten")
	}
}
