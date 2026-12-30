package security

import (
	"fmt"
	"math"
	"time"

	"portal/internal/linux"
)

const (
	cpuThreshold                = 80
	hotDuration                 = 4 * time.Minute
	warming      linux.Coverage = "warming"
)

type thread struct {
	linux.ThreadCounters
	since   float64
	windows int
}

type threads struct {
	boot    string
	hz      uint64
	at      time.Time
	uptime  float64
	first   float64
	windows int
	last    map[uint32]thread
}

// A break in collection invalidates the consecutive CPU windows, not the
// last published assessment or the other independently collected baselines.
func (e *Evaluator) Interrupted() { e.cpu = threads{} }

func (t *threads) observe(p *Plane, s linux.ProbeSample, now time.Time) {
	status := s.Threads.Status
	if !s.Threads.Available() {
		*t = threads{}
		p.check("threads", status, 0)
		return
	}
	dt := s.Uptime - t.uptime
	elapsed := now.Sub(t.at)
	// Compare actual task counters, not ps's lifetime average. Require
	// agreement between the node's monotonic clock and platform time.
	if t.boot != s.Boot || t.hz != s.TickRate || elapsed <= 0 || elapsed > 3*Interval ||
		dt <= 0 || math.Abs(dt-elapsed.Seconds()) > 25 {
		*t = threads{boot: s.Boot, hz: s.TickRate, first: s.Uptime}
	} else {
		t.windows++
	}
	next := make(map[uint32]thread, len(s.Threads.Items))
	for _, item := range s.Threads.Items {
		current := thread{ThreadCounters: item, since: s.Uptime}
		prev, ok := t.last[item.TID]
		if ok && prev.PID == item.PID && prev.Start == item.Start && item.Ticks >= prev.Ticks {
			cpu := float64(item.Ticks-prev.Ticks) * 100 / (dt * float64(s.TickRate))
			if cpu >= cpuThreshold && cpu <= 110 {
				current.since = prev.since
				current.windows = prev.windows + 1
				seconds := s.Uptime - current.since
				if current.windows >= 2 && seconds >= hotDuration.Seconds() {
					p.add(Finding{Rule: "system.cpu", Level: Review, Subject: fmt.Sprintf("PID %d · TID %d", item.PID, item.TID),
						PID: item.PID, Count: int(seconds), Value: fmt.Sprintf("%.1f%%", min(cpu, 100))})
				}
			}
		}
		next[item.TID] = current
	}
	t.at, t.uptime, t.last = now, s.Uptime, next
	if status == linux.Complete && (t.windows < 2 || s.Uptime-t.first < hotDuration.Seconds()) {
		status = warming
	}
	p.check("threads", status, len(next))
}
