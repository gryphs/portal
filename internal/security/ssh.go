package security

import (
	"cmp"
	"slices"
	"time"

	"portal/internal/linux"
)

const (
	sourceThreshold = 5
	totalThreshold  = 20
	highThreshold   = 50
	maxEvents       = 60
)

type Attempts struct {
	Accepted int `json:"accepted"`
	Failed   int `json:"failed"`
}

type Source struct {
	Attempts
	IP string `json:"ip"`
}

type SSHActivity struct {
	Attempts
	Source  string                                    `json:"source"`
	Until   time.Time                                 `json:"until"`
	Minutes [linux.LoginWindow / time.Minute]Attempts `json:"minutes"`
	Sources []Source                                  `json:"sources"`
	Events  []linux.Login                             `json:"events"`
}

type origin struct {
	Source
	streak        int
	beforeSuccess int
	user          string
	root          int
}

func assessSSH(p *Plane, s linux.ProbeSample) *SSHActivity {
	p.check("logins", s.Logins.Status, len(s.Logins.Items))
	p.check("policy", s.Policy.Status, len(s.Policy.Items))
	for _, item := range s.Policy.Items {
		switch item {
		case "permitemptypasswords yes":
			p.add(Finding{Rule: "ssh.empty", Level: High, Subject: "PermitEmptyPasswords yes"})
		case "permitrootlogin yes":
			p.add(Finding{Rule: "ssh.root", Level: Review, Subject: "PermitRootLogin yes"})
		}
	}
	if !s.Logins.Available() {
		return nil
	}
	// Recompute this window on each probe. Neither overlapping windows nor
	// repeated browser requests can inflate failure counts.
	a := &SSHActivity{Source: s.LogSource, Until: s.LogUntil, Sources: []Source{}, Events: []linux.Login{}}
	origins := map[string]*origin{}
	for _, event := range s.Logins.Items {
		o := origins[event.IP]
		if o == nil {
			o = &origin{Source: Source{IP: event.IP}}
			origins[event.IP] = o
		}
		age := max(0, int(s.LogUntil.Sub(event.At)/time.Minute))
		bin := &a.Minutes[max(0, len(a.Minutes)-1-age)]
		if event.Success {
			o.Accepted++
			a.Accepted++
			bin.Accepted++
			if o.streak >= sourceThreshold && o.streak > o.beforeSuccess {
				o.beforeSuccess, o.user = o.streak, event.User
			}
			o.streak = 0
			if event.User == "root" && event.Method == "password" {
				o.root++
			}
		} else {
			o.streak++
			o.Failed++
			a.Failed++
			bin.Failed++
		}
	}
	for i := len(s.Logins.Items) - 1; i >= 0 && len(a.Events) < maxEvents; i-- {
		a.Events = append(a.Events, s.Logins.Items[i])
	}
	for _, o := range origins {
		a.Sources = append(a.Sources, o.Source)
	}
	slices.SortFunc(a.Sources, func(a, b Source) int {
		return cmp.Or(cmp.Compare(b.Failed, a.Failed), cmp.Compare(b.Accepted, a.Accepted), cmp.Compare(a.IP, b.IP))
	})
	if a.Failed >= totalThreshold && a.Sources[0].Failed < totalThreshold {
		level := Review
		if a.Failed >= highThreshold {
			level = High
		}
		p.add(Finding{Rule: "ssh.volume", Level: level, Subject: "SSH", Count: a.Failed})
	}
	for _, src := range a.Sources {
		o := origins[src.IP]
		switch {
		case o.beforeSuccess > 0:
			p.add(Finding{Rule: "ssh.sequence", Level: High, Subject: src.IP, Count: o.beforeSuccess, Value: o.user})
		case src.Failed >= sourceThreshold:
			level := Review
			if src.Failed >= totalThreshold {
				level = High
			}
			p.add(Finding{Rule: "ssh.failures", Level: level, Subject: src.IP, Count: src.Failed})
		}
		if o.root > 0 {
			p.add(Finding{Rule: "ssh.rootPassword", Level: Review, Subject: src.IP, Count: o.root})
		}
	}
	if len(a.Sources) > 6 {
		a.Sources = slices.Clone(a.Sources[:6])
	}
	return a
}
