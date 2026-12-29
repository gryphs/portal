package monitor

import (
	"portal/internal/inventory"
	"portal/internal/linux"
	"testing"
	"time"
)

func TestFleetAveragesVisibleDistinctHosts(t *testing.T) {
	now := time.Date(2026, 1, 1, 4, 0, 10, 0, time.UTC)
	m := &Monitor{entries: map[string]*entry{
		"a": {revision: 2, history: []linux.Point{
			{At: now.Add(-2 * time.Hour), CPU: 90},
			{At: now.Add(-65 * time.Second), CPU: 55},
			{At: now.Add(-time.Second), CPU: 100},
			{At: now, CPU: 30, Memory: 20, Rx: 90, Tx: 10},
		}},
		"b": {revision: 1, history: []linux.Point{{At: now, CPU: 10, Memory: 60, Rx: 30, Tx: 40}}},
		"c": {revision: 1, history: []linux.Point{{At: now, CPU: 80, Memory: 80, Rx: 999, Tx: 999}}},
		"d": {revision: 3, history: []linux.Point{{At: now, CPU: 99}}},
	}}
	got := m.Aggregate([]inventory.Host{{ID: "a", Revision: 2}, {ID: "b", Revision: 1}, {ID: "d", Revision: 1}}, now)
	if len(got) != 3 || got[0].CPU != 55 || got[1].Samples != 0 || got[2].Samples != 2 ||
		got[2].CPU != 20 || got[2].Memory != 40 || got[2].Rx != 120 || got[2].Tx != 50 {
		t.Fatal(got)
	}
	if len(m.Aggregate(nil, now)) != 0 {
		t.Fatal("no hosts allowed")
	}
}

func TestRollupWeighsEachVisibleNodeOnce(t *testing.T) {
	now := time.Date(2026, 1, 1, 3, 33, 40, 0, time.UTC)
	a, b := &entry{revision: 2}, &entry{revision: 1}
	m := &Monitor{entries: map[string]*entry{"a": a, "b": b, "c": a}}
	a.series.Add(linux.Point{At: now.Add(-11 * time.Minute), CPU: 4})
	a.series.Add(linux.Point{At: now.Add(-20 * time.Second), CPU: 30, Rx: 21, Disk: 20})
	a.series.Add(linux.Point{At: now, CPU: 50, Rx: 23, Disk: 30})
	b.series.Add(linux.Point{At: now, CPU: 80, Rx: 50, Disk: 55})
	scope := []inventory.Host{{ID: "a", Revision: 2}, {ID: "b", Revision: 1}, {ID: "c", Revision: 1}}
	points := m.Rollup(scope, now, false)
	if len(points) != 3 || points[0].CPU != 4 || points[1].Samples != 0 || points[2].Samples != 2 ||
		points[2].Readings != 3 || points[2].CPU != 60 || points[2].Rx != 72 || points[2].Disk != 40 {
		t.Fatal(points)
	}
	weekly := m.Rollup(scope[:1], now, true)
	if len(weekly) != 1 || weekly[0].CPU != 28 || weekly[0].Readings != 3 {
		t.Fatal(weekly)
	}
}
