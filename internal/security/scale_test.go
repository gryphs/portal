package security

import (
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
	"time"

	"portal/internal/linux"
)

// Exercise the evaluator at the collector's count limits without SSH, actual
// logs, executable names or account data from the machine running the test.
func fleetSample() linux.ProbeSample {
	s := sample()
	s.Units.Items = nil
	s.Enabled.Items = nil
	s.Accounts.Items = nil
	s.Groups.Items = nil
	s.Threads.Items = nil
	s.Listeners.Items = nil
	for i := range 2048 {
		name := "task-" + strconv.Itoa(i)
		s.Units.Items = append(s.Units.Items, linux.ServiceEvidence{Name: name + ".service", PID: uint32(i + 1), State: "active", Location: "normal"})
		s.Enabled.Items = append(s.Enabled.Items, name+".service")
		s.Accounts.Items = append(s.Accounts.Items, linux.LocalUser{Name: name, UID: uint32(i + 1000), Shell: true})
		s.Groups.Items = append(s.Groups.Items, linux.GroupMember{Group: "docker", User: name})
		s.Listeners.Items = append(s.Listeners.Items, linux.Listener{Protocol: "tcp", Address: "0.0.0.0:" + strconv.Itoa(30000+i)})
	}
	for i := range 4096 {
		s.Threads.Items = append(s.Threads.Items, linux.ThreadCounters{PID: uint32(i%2048 + 1), TID: uint32(i + 1), Start: 100, Ticks: 100})
	}
	for i := range 1001 {
		s.Logins.Items = append(s.Logins.Items, linux.Login{At: now.Add(-time.Minute), IP: fmt.Sprintf("2001:db8::%x", i%100), Method: "password"})
	}
	return s
}

func TestLargeAssessmentRetainsCountsNotInventories(t *testing.T) {
	e := new(Evaluator)
	s := fleetSample()
	e.Evaluate(s, now)
	for i := range s.Units.Items {
		s.Units.Items[i].Location = "temporary"
		s.Accounts.Items[i].UID = 0
	}
	s.Uptime += 120
	a := e.Evaluate(s, now.Add(Interval))
	if a.High != 4097 || a.Review != 100 || a.SSH.Failed != 1001 || len(a.SSH.Events) != 60 || len(a.SSH.Sources) != 6 {
		t.Fatal("unexpected totals", a.High, a.Review, a.SSH.Failed)
	}
	for _, p := range a.Planes {
		if len(p.Findings) != min(p.High, maxPerLevel)+min(p.Review, maxPerLevel) {
			t.Fatal("unbounded plane", p.ID)
		}
	}
	if out, err := json.Marshal(a); err != nil || len(out) > 32<<10 {
		t.Fatal("unexpected report growth", len(out), err)
	}
}

func BenchmarkSecurityEvaluation(b *testing.B) {
	for name, s := range map[string]linux.ProbeSample{"small": sample(), "full": fleetSample()} {
		b.Run(name, func(b *testing.B) {
			e := new(Evaluator)
			at := now
			e.Evaluate(s, at)
			b.ReportAllocs()
			for b.Loop() {
				at = at.Add(Interval)
				s.Uptime += Interval.Seconds()
				e.Evaluate(s, at)
			}
		})
	}
}
