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
