// Package alerts evaluates Portal observations without initiating additional
// SSH connections, running commands, or contacting any external service.
package alerts

import (
	"crypto/rand"
	"errors"
	"time"
)

const RetainedPerHost = 24
const recentLimit = 250

var ErrInvalid = errors.New("invalid alert configuration")

type Rules struct {
	Revision    uint64 `json:"revision"`
	CPU         int    `json:"cpu"`
	Memory      int    `json:"memory"`
	Disk        int    `json:"disk"`
	Consecutive int    `json:"consecutive"`
	Offline     int    `json:"offline"`
}

func defaults() Rules {
	return Rules{CPU: 90, Memory: 90, Disk: 90, Consecutive: 3, Offline: 2}
}

func (r Rules) valid() bool {
	for _, v := range []int{r.CPU, r.Memory, r.Disk} {
		if v < 10 || v > 100 {
			return false
		}
	}
	return r.Consecutive >= 1 && r.Consecutive <= 10 && r.Offline >= 1 && r.Offline <= 6
}

type Incident struct {
	ID           string     `json:"id"`
	Host         string     `json:"host"`
	Revision     uint64     `json:"revision"`
	Kind         string     `json:"kind"`
	At           time.Time  `json:"at"`
	Reason       string     `json:"reason,omitempty"`
	Value        float64    `json:"value"`
	Threshold    int        `json:"threshold"`
	Checks       int        `json:"checks"`
	Acknowledged *time.Time `json:"acknowledged,omitempty"`
	By           string     `json:"by,omitempty"`
	Resolved     *time.Time `json:"resolved,omitempty"`
}

type Silence struct {
	ID       string    `json:"id"`
	Host     string    `json:"host"`
	Revision uint64    `json:"revision"`
	Until    time.Time `json:"until"`
	By       string    `json:"by,omitempty"`
}

type history struct {
	Revision uint64
	Active   [4]*Incident
	Recent   []Incident
	Silence  *Silence
}

type counter struct {
	Last      time.Time
	High, Low int
}
type tracking struct {
	Resources   [3]counter
	Failures    int
	LastFailure time.Time
}

type Observation struct {
	Host              string
	Revision          uint64
	At                time.Time
	Status, Reason    string
	CPU, Memory, Disk float64
	DiskKnown         bool
}

type change struct{ action, kind string }
type evaluation struct {
	history
	tracking
	changes []change
}

func (ev *evaluation) resolve(index int, at time.Time) {
	if ev.Active[index] == nil {
		return
	}
	done := *ev.Active[index]
	ev.Active[index] = nil
	done.Resolved = &at
	ev.Recent = append([]Incident{done}, ev.Recent[:min(len(ev.Recent), RetainedPerHost-1)]...)
	ev.changes = append(ev.changes, change{"alert.resolve", done.Kind})
}
func (ev *evaluation) open(obs Observation, index int, kind string, value float64, threshold, checks int) {
	ev.Active[index] = &Incident{ID: rand.Text(), Host: obs.Host, Revision: obs.Revision, Kind: kind, At: obs.At,
		Reason: obs.Reason, Value: value, Threshold: threshold, Checks: checks}
	ev.changes = append(ev.changes, change{"alert.open", kind})
}

// A blocked identity is not retried automatically by the monitor. Treat it
// as urgent immediately and do not let an acknowledged outage mask it.
func (ev *evaluation) disconnected(r Rules, o Observation) {
	ev.Resources = [3]counter{}
	if o.Status == "blocked" {
		ev.Failures = 0
		if current := ev.Active[3]; current != nil && current.Kind == "blocked" && current.Reason == o.Reason {
			return
		}
		ev.resolve(3, o.At)
		ev.open(o, 3, "blocked", 0, 0, 1)
		return
	}
	if !ev.LastFailure.IsZero() && o.At.Sub(ev.LastFailure) < 15*time.Second {
		return
	}
	ev.LastFailure = o.At
	ev.Failures++
	if ev.Failures >= r.Offline && ev.Active[3] == nil {
		ev.open(o, 3, "offline", 0, 0, ev.Failures)
	}
}

// Resource incidents use hysteresis. A single dip cannot clear an active
// incident, and values on the threshold cannot alternately open and close it.
func (ev *evaluation) observe(r Rules, o Observation) {
	if o.Status != "online" {
		ev.disconnected(r, o)
		return
	}
	ev.Failures = 0
	ev.LastFailure = time.Time{}
	ev.resolve(3, o.At)
	limits := [3]int{r.CPU, r.Memory, r.Disk}
	names := [3]string{"cpu", "memory", "disk"}
	for i, value := range [3]float64{o.CPU, o.Memory, o.Disk} {
		c := &ev.Resources[i]
		if i == 2 && !o.DiskKnown {
			*c = counter{}
			continue
		}
		elapsed := o.At.Sub(c.Last)
		if elapsed < 15*time.Second {
			continue
		}
		if elapsed > time.Minute {
			*c = counter{}
		}
		c.Last = o.At
		limit := limits[i]
		if ev.Active[i] == nil {
			if value >= float64(limit) {
				c.High++
			} else {
				c.High = 0
			}
			if c.High >= r.Consecutive {
				ev.open(o, i, names[i], value, limit, c.High)
				c.High = 0
			}
		} else {
			if value <= float64(limit-3) {
				c.Low++
			} else {
				c.Low = 0
			}
			if c.Low >= 2 {
				ev.resolve(i, o.At)
				c.Low = 0
			}
		}
	}
}
