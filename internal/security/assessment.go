// Package security turns read-only, per-node observations into an
// explainable assessment. It has no SSH, database or enforcement capability.
package security

import (
	"slices"
	"time"

	"portal/internal/linux"
)

type Level string

const (
	High    Level = "high"
	Review  Level = "review"
	Clear   Level = "clear"
	Unknown Level = "unknown"

	Interval     = 2 * time.Minute
	ChangeWindow = 30 * time.Minute
	maxPerLevel  = 8
)

// A finding is a lead to investigate, never an authorization to act. A
// subject may be displayed, but only a separate validated PID or unit can
// identify a target for a read-only drill-down.
type Finding struct {
	Rule    string       `json:"rule"`
	Level   Level        `json:"level"`
	Subject string       `json:"subject"`
	Value   string       `json:"value,omitempty"`
	Count   int          `json:"count,omitempty"`
	PID     uint32       `json:"pid,omitempty"`
	Unit    string       `json:"unit,omitempty"`
	Login   *linux.Login `json:"login,omitempty"`
	CPU     *ThreadLoad  `json:"cpu,omitempty"`
}

type Check struct {
	ID     string         `json:"id"`
	Status linux.Coverage `json:"status"`
	Count  int            `json:"count"`
}

type Risk struct {
	Level    Level `json:"level"`
	High     int   `json:"high"`
	Review   int   `json:"review"`
	Complete int   `json:"complete"`
	Total    int   `json:"total"`
}

type Plane struct {
	Risk
	ID       string    `json:"id"`
	Checks   []Check   `json:"checks"`
	Findings []Finding `json:"findings"`
}

type Summary struct {
	Risk
	At time.Time `json:"at"`
}

type Assessment struct {
	Summary
	Planes []Plane      `json:"planes"`
	SSH    *SSHActivity `json:"ssh,omitempty"`
}

// One evaluator per inventory generation. Only a single probe may update
// it at once. Returned snapshots never reference mutable baseline data.
type Evaluator struct {
	enabled, users, groups, sockets baseline
	cpu                             threads
}

// Retain only the current set and the first observation of each addition.
// Incomplete lists do not teach us a new normal or create false additions
// when permissions return.
type baseline map[string]time.Time

func (b *baseline) changes(now time.Time, current []string, status linux.Coverage) []string {
	if status != linux.Complete {
		return nil
	}
	next := make(baseline, len(current))
	var recent []string
	for _, id := range current {
		if _, dup := next[id]; dup {
			continue
		}
		added, exists := (*b)[id]
		if !exists && *b != nil {
			added = now
		}
		next[id] = added
		if !added.IsZero() && now.Sub(added) >= 0 && now.Sub(added) < ChangeWindow {
			recent = append(recent, id)
		}
	}
	*b = next
	slices.Sort(recent)
	return recent
}

func (r *Risk) classify() {
	switch {
	case r.High > 0:
		r.Level = High
	case r.Review > 0:
		r.Level = Review
	case r.Total == 0 || r.Complete < r.Total:
		r.Level = Unknown
	default:
		r.Level = Clear
	}
}

func (p *Plane) check(id string, status linux.Coverage, count int) {
	p.Checks = append(p.Checks, Check{id, status, count})
	p.Total++
	if status == linux.Complete {
		p.Complete++
	}
}

// Bound the detail list independently at each level: a flood of low priority
// signals must not suppress a high priority finding or hide the true count.
func (p *Plane) add(f Finding) {
	if f.Level == High {
		p.High++
		if p.High > maxPerLevel {
			return
		}
	} else {
		p.Review++
		if p.Review > maxPerLevel {
			return
		}
	}
	p.Findings = append(p.Findings, f)
}

func (e *Evaluator) Evaluate(s linux.ProbeSample, now time.Time) *Assessment {
	a := &Assessment{Summary: Summary{At: now}, Planes: []Plane{
		{ID: "ssh"}, {ID: "service"}, {ID: "system"}, {ID: "identity"}, {ID: "network"},
	}}
	a.SSH = assessSSH(&a.Planes[0], s)
	hot := e.system(&a.Planes[2], s, now)
	e.services(&a.Planes[1], s, now, hot)
	e.identity(&a.Planes[3], s, now)
	e.network(&a.Planes[4], s, now)
	for i := range a.Planes {
		p := &a.Planes[i]
		p.classify()
		if p.Findings == nil {
			p.Findings = []Finding{}
		}
		slices.SortStableFunc(p.Findings, func(x, y Finding) int {
			if x.Level == y.Level {
				return 0
			}
			if x.Level == High {
				return -1
			}
			return 1
		})
		a.High += p.High
		a.Review += p.Review
		a.Total += p.Total
		a.Complete += p.Complete
	}
	a.classify()
	return a
}
