// Package telemetry stores bounded, encrypted rollups. It has no scheduler
// or network access. The monitor owns synchronization and sampling.
package telemetry

import (
	"fmt"
	"slices"
	"time"

	"portal/internal/linux"
	"portal/internal/store"
)

const (
	Day            = 24 * time.Hour
	Week           = 7 * Day
	Fine           = 5 * time.Minute
	Coarse         = time.Hour
	sampleInterval = 20 * time.Second
	// One extra segment at each resolution covers partial hours / days.
	fineSlots   = 25
	coarseSlots = 8
	slots       = fineSlots + coarseSlots
)

type bin struct {
	At     int64      `json:"t"`
	Count  int        `json:"n"`
	Totals [5]float64 `json:"s"`
}
type segment struct {
	Revision uint64 `json:"v"`
	Last     int64  `json:"l"`
	Bins     []bin  `json:"b"`
}
type Series struct {
	parts      [slots]segment
	dirty      [slots]uint64
	generation uint64
	last       int64
}

func key(id string, index int) string {
	return fmt.Sprintf("trends.v1.%s.%02d", id, index)
}

// Purge runs in the same transaction that changes or removes a host.
// A new target can never inherit a previous endpoint's measurements.
func Purge(tx *store.Tx, id string) error {
	for i := range slots {
		k := key(id, i)
		if tx.Has(store.Settings, k) {
			if err := tx.Delete(store.Settings, k); err != nil {
				return err
			}
		}
	}
	return nil
}

func part(at int64, coarse bool) (int, int64, int64) {
	if coarse {
		return fineSlots + int(at/86400%coarseSlots), 86400, 3600
	}
	return int(at / 3600 % fineSlots), 3600, 300
}

func (s *Series) mark(index int) {
	s.generation++
	s.dirty[index] = s.generation
}

// Add accepts at most one observation in each 20-second UTC interval so
// repeated manual refreshes cannot disproportionately influence the means.
func (s *Series) Add(p linux.Point) {
	t := p.At.UTC().Truncate(sampleInterval).Unix()
	if t <= s.last {
		return
	}
	s.last = t
	s.add(t, p, false)
	s.add(t, p, true)
}
func (s *Series) add(t int64, p linux.Point, coarse bool) {
	index, width, step := part(t, coarse)
	a := &s.parts[index]
	if a.Last/width != t/width {
		*a = segment{}
	}
	bucket := t - t%step
	if len(a.Bins) == 0 || a.Bins[len(a.Bins)-1].At != bucket {
		a.Bins = append(a.Bins, bin{At: bucket})
	}
	b := &a.Bins[len(a.Bins)-1]
	b.Count++
	for i, n := range [5]float64{p.CPU, p.Memory, p.Disk, p.Rx, p.Tx} {
		b.Totals[i] += n
	}
	a.Last = t
	s.mark(index)
}

// Each yields a per-host mean and the raw observation count in each bin.
// Slots wrap independently, so callers should index by the UTC timestamp.
func (s *Series) Each(step time.Duration, from, until time.Time, emit func(linux.Point, int)) {
	lower, upper := from.Unix(), until.Unix()
	start, end := 0, fineSlots
	if step == Coarse {
		start, end = fineSlots, slots
	}
	for i := start; i < end; i++ {
		for _, b := range s.parts[i].Bins {
			if b.At < lower || b.At > upper {
				continue
			}
			n := float64(b.Count)
			emit(linux.Point{At: time.Unix(b.At, 0).UTC(), CPU: b.Totals[0] / n, Memory: b.Totals[1] / n, Disk: b.Totals[2] / n, Rx: b.Totals[3] / n, Tx: b.Totals[4] / n}, b.Count)
		}
	}
}

// Trim also handles offline hosts whose ring slots are no longer overwritten.
// The public window is exact even between persistence checkpoints.
func (s *Series) Trim(now time.Time) {
	fine := now.UTC().Truncate(Fine).Add(-Day).Unix()
	coarse := now.UTC().Truncate(Coarse).Add(-Week).Unix()
	for i := range s.parts {
		a := &s.parts[i]
		if len(a.Bins) == 0 {
			continue
		}
		cutoff := fine
		if i >= fineSlots {
			cutoff = coarse
		}
		n := 0
		for n < len(a.Bins) && a.Bins[n].At < cutoff {
			n++
		}
		if n == 0 {
			continue
		}
		if n == len(a.Bins) {
			*a = segment{}
		} else {
			a.Bins = slices.Clone(a.Bins[n:])
		}
		s.mark(i)
	}
}

func valid(a segment, index int) bool {
	if a.Last <= 0 || a.Last%20 != 0 {
		return false
	}
	expected, width, step := part(a.Last, index >= fineSlots)
	if expected != index || len(a.Bins) == 0 || int64(len(a.Bins)) > width/step {
		return false
	}
	prev := int64(0)
	for _, b := range a.Bins {
		if b.At <= prev || b.At > a.Last || b.At/width != a.Last/width || b.At%step != 0 || b.Count <= 0 || int64(b.Count) > step/20 {
			return false
		}
		prev = b.At
	}
	return prev == a.Last-a.Last%step
}

func Load(tx *store.Tx, id string, revision uint64, now time.Time) (Series, error) {
	var s Series
	for i := range slots {
		k := key(id, i)
		if !tx.Has(store.Settings, k) {
			continue
		}
		a, err := store.Get[segment](tx, store.Settings, k)
		if err != nil {
			return Series{}, err
		}
		if a.Revision != revision {
			s.mark(i)
			continue
		}
		if !valid(a, i) {
			return Series{}, store.ErrSchema
		}
		// A backwards wall-clock adjustment must not prevent further sampling.
		if a.Last > now.Unix() {
			s.mark(i)
			continue
		}
		s.last = max(s.last, a.Last)
		s.parts[i] = a
	}
	s.Trim(now)
	return s, nil
}

type Change struct {
	index      int
	generation uint64
	value      segment
}

// Changes returns an immutable copy. The scheduler never holds its
// collection mutex while waiting for the database writer or a disk sync.
func (s *Series) Changes(revision uint64) []Change {
	var edits []Change
	for i, v := range s.dirty {
		if v == 0 {
			continue
		}
		a := s.parts[i]
		a.Bins = slices.Clone(a.Bins)
		a.Revision = revision
		edits = append(edits, Change{i, v, a})
	}
	return edits
}

func Write(tx *store.Tx, id string, changes []Change) error {
	for _, change := range changes {
		k := key(id, change.index)
		if len(change.value.Bins) == 0 {
			if tx.Has(store.Settings, k) {
				if err := tx.Delete(store.Settings, k); err != nil {
					return err
				}
			}
			continue
		}
		if err := tx.Put(store.Settings, k, change.value); err != nil {
			return err
		}
	}
	return nil
}

func (s *Series) Committed(changes []Change) {
	for _, c := range changes {
		if s.dirty[c.index] == c.generation {
			s.dirty[c.index] = 0
		}
	}
}
