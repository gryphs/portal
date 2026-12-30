package security

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"portal/internal/linux"
)

var now = time.Date(2026, 1, 1, 12, 30, 0, 0, time.UTC)

func evidence[T any](items ...T) linux.Evidence[T] {
	return linux.Evidence[T]{Status: linux.Complete, Items: items}
}

func sample() linux.ProbeSample {
	return linux.ProbeSample{
		Logins: evidence[linux.Login](), LogSource: "journal", LogUntil: now,
		Policy:  evidence("permitrootlogin no", "permitemptypasswords no", "passwordauthentication no"),
		Units:   evidence(linux.ServiceEvidence{Name: "determiner.service", State: "active"}),
		Enabled: evidence("backup.timer", "app.service"),
		Threads: evidence(linux.ThreadCounters{PID: 4, TID: 16, Start: 1, Ticks: 1000}),
		Boot:    "boot", Uptime: 3600, TickRate: 100,
		Startup: evidence[linux.StartupEvidence](), StartupFiles: 1,
		Accounts:    evidence(linux.LocalUser{Name: "root", Shell: true}, linux.LocalUser{Name: "private-account", UID: 99}),
		Groups:      evidence(linux.GroupMember{Group: "sudo", User: "private-account"}),
		Permissions: evidence(linux.Permission{Path: "/etc/shadow", Mode: 0640}),
		Listeners:   evidence(linux.Listener{Protocol: "tcp", Address: "127.0.0.1:6379"}, linux.Listener{Protocol: "tcp", Address: "[::1]:2375"}),
	}
}

func find(a *Assessment, rule string) Finding {
	for _, p := range a.Planes {
		for _, f := range p.Findings {
			if f.Rule == rule {
				return f
			}
		}
	}
	return Finding{}
}

func TestCoverageAndPrivacy(t *testing.T) {
	e := new(Evaluator)
	s := sample()
	first := e.Evaluate(s, now)
	if first.Level != Unknown || first.Total != 10 || first.Complete != 9 || first.SSH == nil || first.Planes[2].Checks[0].Status != warming {
		t.Fatal(first)
	}
	for i := 1; i < 3; i++ {
		s.Uptime += Interval.Seconds()
		a := e.Evaluate(s, now.Add(time.Duration(i)*Interval))
		if i == 2 && (a.Level != Clear || a.Complete != 10) {
			t.Fatal(a)
		}
	}
	s.Logins.Status = linux.Denied
	s.Units.Status = linux.Missing
	a := e.Evaluate(s, now.Add(6*time.Minute))
	if a.SSH != nil || a.Level != Unknown || a.Planes[0].Level != Unknown || a.Planes[1].Level != Unknown {
		t.Fatal(a)
	}
	b, err := json.Marshal(first)
	if err != nil || strings.Contains(string(b), "private-account") || strings.Contains(string(b), "backup.timer") || strings.Contains(string(b), "determiner.service") {
		t.Fatal("baseline leaked to UI")
	}
}

func TestSSHSequenceAndVolume(t *testing.T) {
	for _, tc := range []struct {
		fails              int
		after, distributed bool
		rule               string
		level              Level
	}{
		{4, true, false, "", Clear},
		{5, false, false, "ssh.failures", Review},
		{20, false, false, "ssh.failures", High},
		{5, true, false, "ssh.sequence", High},
		{19, false, true, "", Clear},
		{20, false, true, "ssh.volume", Review},
		{100, false, true, "ssh.volume", High},
	} {
		s := sample()
		success := linux.Login{At: now, IP: "192.0.2.1", Method: "publickey", User: "pat", Success: true}
		if !tc.after {
			s.Logins.Items = append(s.Logins.Items, success)
		}
		for i := range tc.fails {
			event := linux.Login{At: now.Add(-time.Minute), IP: "192.0.2.1", Method: "password"}
			if tc.distributed {
				event.IP = fmt.Sprintf("192.0.2.%d", i+1)
			}
			s.Logins.Items = append(s.Logins.Items, event)
		}
		if tc.after {
			s.Logins.Items = append(s.Logins.Items, success)
		}
		e := new(Evaluator)
		for j := range 2 {
			a := e.Evaluate(s, now.Add(time.Duration(j)*Interval))
			if a.Planes[0].Level != tc.level || find(a, tc.rule).Rule != tc.rule || a.SSH.Accepted != 1 || a.SSH.Failed != tc.fails ||
				a.SSH.Minutes[13].Failed != tc.fails || a.SSH.Minutes[14].Accepted != 1 || len(a.SSH.Events) != min(tc.fails+1, maxEvents) || len(a.SSH.Sources) > 6 {
				t.Fatalf("case %+v: %+v", tc, a.Planes[0])
			}
		}
	}
}

func TestMultiplePlanesAndBoundedFindings(t *testing.T) {
	s := sample()
	s.Policy = evidence("permitrootlogin yes", "permitemptypasswords yes")
	s.Logins = evidence(linux.Login{At: now, IP: "2001:db8::1", Success: true, Method: "password", User: "root"})
	s.Enabled = evidence("xmrig.timer", "xmrig.service")
	s.Units = evidence(
		linux.ServiceEvidence{Name: "xmrig.service", State: "active"},
		linux.ServiceEvidence{Name: "odd.service", Location: "temporary", PID: 15, State: "active"},
		linux.ServiceEvidence{Name: "auditd.service", State: "failed"},
		linux.ServiceEvidence{Name: "svc.service", Location: "miner"},
		linux.ServiceEvidence{Name: "another.service", Location: "fragment"})
	s.Startup = evidence(linux.StartupEvidence{Kind: "pipe", Line: 2}, linux.StartupEvidence{Kind: "temporary", Line: 1})
	s.Accounts = evidence(linux.LocalUser{Name: "other"}, linux.LocalUser{Name: "daemon", UID: 8, Shell: true}, linux.LocalUser{Name: "pat", UID: 1001, EmptyField: true})
	s.Permissions = evidence(linux.Permission{UID: 1}, linux.Permission{Path: "/etc/shadow", Mode: 0644}, linux.Permission{Mode: 0666}, linux.Permission{Mode: 0660})
	s.Listeners = evidence(linux.Listener{Protocol: "tcp", Address: "*:6379"}, linux.Listener{Protocol: "tcp", Address: "*:6379"}, linux.Listener{Protocol: "tcp", Address: "[::]:2375"})
	s.Units.Status = linux.Partial
	a := new(Evaluator).Evaluate(s, now)
	for _, rule := range []string{"ssh.root", "ssh.empty", "ssh.rootPassword", "service.name", "service.temporary", "service.fragment", "service.miner", "service.failed", "startup.pipe", "startup.temporary", "identity.uid0", "identity.shell", "identity.empty", "permissions.owner", "permissions.shadow", "permissions.world", "permissions.group", "network.sensitive"} {
		if find(a, rule).Rule != rule {
			t.Error("missing", rule)
		}
	}
	if a.Level != High || a.Complete != 8 || a.High != 10 || a.Review != 10 || find(a, "service.temporary").PID != 15 || a.Planes[1].Review != 3 || a.Planes[4].Review != 2 {
		t.Fatalf("incorrect totals: %+v", a)
	}
	for i := range 200 {
		s.Accounts.Items = append(s.Accounts.Items, linux.LocalUser{Name: fmt.Sprintf("other%d", i)})
	}
	a = new(Evaluator).Evaluate(s, now)
	if a.Planes[3].High != 205 || len(a.Planes[3].Findings) != maxPerLevel+2 {
		t.Fatal("unbounded detail or lost count")
	}
}

func TestNewEntriesRequireCompleteBaseline(t *testing.T) {
	e := new(Evaluator)
	s := sample()
	e.Evaluate(s, now)
	s.Accounts.Items[1].Shell = true
	s.Enabled.Items = append(s.Enabled.Items, "new.timer")
	s.Listeners.Items = append(s.Listeners.Items, linux.Listener{Protocol: "tcp", Address: "0.0.0.0:8000"})
	s.Enabled.Status = linux.Partial
	early := e.Evaluate(s, now.Add(Interval))
	if early.Review != 2 || find(early, "service.added").Rule != "" {
		t.Fatal(early)
	}
	s.Enabled.Status = linux.Complete
	for _, at := range []time.Duration{2 * Interval, 10 * Interval} {
		a := e.Evaluate(s, now.Add(at))
		if a.Review != 3 || find(a, "identity.added").Subject != "private-account" || find(a, "network.added").Subject != "TCP 0.0.0.0:8000" || find(a, "service.added").Subject != "new.timer" {
			t.Fatal(a)
		}
	}
	if a := e.Evaluate(s, now.Add(ChangeWindow+2*Interval)); a.Review != 0 {
		t.Fatal("expired change", a)
	}
}

func TestCPURequiresSameThreadAndSustainedIntervals(t *testing.T) {
	for _, tc := range []string{"hot", "burst", "reboot", "reuse", "pid", "gap", "interrupt", "missing", "clock", "fast", "reset"} {
		t.Run(tc, func(t *testing.T) {
			e, s := new(Evaluator), sample()
			e.Evaluate(s, now)
			th := &s.Threads.Items[0]
			th.Ticks += 9600
			s.Uptime += 120
			a := e.Evaluate(s, now.Add(Interval))
			if a.Review != 0 {
				t.Fatal("one observation is not sustained")
			}
			at := now.Add(2 * Interval)
			s.Uptime += 120
			th.Ticks += 9600
			switch tc {
			case "burst":
				th.Ticks--
			case "reboot":
				s.Boot = "new"
			case "reuse":
				th.Start++
			case "pid":
				th.PID++
			case "gap":
				at = at.Add(time.Hour)
				s.Uptime += 3600
				th.Ticks += 360000
			case "interrupt":
				e.Interrupted()
			case "missing":
				s.Threads.Status = linux.Denied
			case "clock":
				at = at.Add(time.Minute)
			case "fast":
				s.Uptime -= 110
				at = at.Add(-110 * time.Second)
				th.Ticks -= 8800
			case "reset":
				th.Ticks = 0
			}
			a = e.Evaluate(s, at)
			if tc == "hot" {
				f := find(a, "system.cpu")
				if f.PID != 4 || f.Count != 240 || f.Value != "80.0%" || a.Review != 1 {
					t.Fatal(a)
				}
			} else if a.Review != 0 {
				t.Fatal("false positive", a)
			}
		})
	}
}

func TestGroupChangesAndLoginCorrelation(t *testing.T) {
	e := new(Evaluator)
	s := sample()
	pat := linux.GroupMember{Group: "docker", User: "pat"}
	s.Logins = evidence(linux.Login{At: now, IP: "192.0.2.4", User: "pat", Success: true})
	if a := e.Evaluate(s, now); a.High+a.Review != 0 {
		t.Fatal("first observation flagged")
	}
	s.Groups.Items = append(s.Groups.Items, pat)
	s.Groups.Status = linux.Partial
	if a := e.Evaluate(s, now.Add(Interval)); a.High+a.Review != 0 {
		t.Fatal("partial membership changed baseline")
	}
	s.Groups.Status = linux.Complete
	a := e.Evaluate(s, now.Add(2*Interval))
	f := find(a, "identity.group")
	if a.High != 1 || f.Level != High || f.Value != "docker" || f.Subject != "pat" || f.Login == nil || f.Login.IP != "192.0.2.4" {
		t.Fatal("missing correlation", f)
	}
	s.Logins.Items[0].User = "Pat"
	s.Logins.Items = append(s.Logins.Items, linux.Login{At: now, IP: "192.0.2.5", User: "pat", Success: false})
	next := find(e.Evaluate(s, now.Add(3*Interval)), "identity.group")
	if next.Login != nil || next.Level != Review || f.Login.User != "pat" {
		t.Fatal("wrong account, failed event or snapshot mutation", next)
	}
	if expired := find(e.Evaluate(s, now.Add(2*Interval+ChangeWindow)), "identity.group"); expired.Rule != "" {
		t.Fatal("change did not expire", expired)
	}
}

func TestHotThreadServiceCorrelation(t *testing.T) {
	e := new(Evaluator)
	s := sample()
	s.Units = evidence(linux.ServiceEvidence{Name: "xmrig.service", State: "active", PID: 4})
	for i := range 3 {
		a := e.Evaluate(s, now.Add(time.Duration(i)*Interval))
		service := find(a, "service.name")
		system := find(a, "system.cpu")
		if i < 2 && (service.Level != Review || service.CPU != nil || system.Rule != "") {
			t.Fatal("premature correlation", service)
		}
		if i == 2 && (service.Level != High || service.CPU == nil || *service.CPU != (ThreadLoad{TID: 16, Seconds: 240, Percent: 85}) || system.Unit != "xmrig.service") {
			t.Fatal("missing matching service", service, system)
		}
		s.Threads.Items[0].Ticks += 10200
		s.Uptime += 120
	}
	s.Units.Items[0].PID = 17
	a := e.Evaluate(s, now.Add(3*Interval))
	if f := find(a, "service.name"); f.CPU != nil || f.Level != Review || find(a, "system.cpu").Unit != "" {
		t.Fatal("crossed process identities", f)
	}
}
