package security

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"portal/internal/linux"
)

// Names alone are weak evidence. Flag the exact tool name or a delimited
// token, never a substring such as "miner" in an unrelated service.
var suspiciousName = regexp.MustCompile(`(?i)(^|[-_.@])(xmrig|cpuminer|minerd|kdevtmpfsi|kinsing)([_.@-]|$)`)

func (e *Evaluator) services(p *Plane, s linux.ProbeSample, now time.Time, hot map[uint32]*ThreadLoad) {
	p.check("units", s.Units.Status, len(s.Units.Items))
	p.check("enabled", s.Enabled.Status, len(s.Enabled.Items))
	flagged := map[string]bool{}
	for _, u := range s.Units.Items {
		f := Finding{Subject: u.Name, Value: u.State, Unit: u.Name, Level: Review, PID: u.PID}
		switch {
		case u.Location == "fragment":
			f.Rule, f.Level = "service.fragment", High
		case u.Location == "temporary":
			f.Rule, f.Level = "service.temporary", High
		case u.Location == "miner":
			f.Rule, f.Level = "service.miner", High
		case u.State == "active" && suspiciousName.MatchString(u.Name):
			f.Rule = "service.name"
		case u.State == "failed" && slices.Contains([]string{"fail2ban.service", "auditd.service", "firewalld.service", "ufw.service", "apparmor.service"}, u.Name):
			f.Rule = "service.failed"
		default:
			continue
		}
		if u.State == "active" && hot[u.PID] != nil {
			f.CPU = hot[u.PID]
			f.Level = High
		}
		p.add(f)
		flagged[u.Name] = true
	}
	for _, name := range s.Enabled.Items {
		if !flagged[name] && suspiciousName.MatchString(name) {
			p.add(enabledFinding("service.name", name))
			flagged[name] = true
		}
	}
	for _, name := range e.enabled.changes(now, s.Enabled.Items, s.Enabled.Status) {
		if !flagged[name] {
			p.add(enabledFinding("service.added", name))
		}
	}
}

func enabledFinding(rule, name string) Finding {
	f := Finding{Rule: rule, Level: Review, Subject: name, Value: "enabled"}
	if strings.HasSuffix(name, ".service") && !strings.HasSuffix(name, "@.service") {
		f.Unit = name
	}
	return f
}

func (e *Evaluator) system(p *Plane, s linux.ProbeSample, now time.Time) map[uint32]*ThreadLoad {
	hot := e.cpu.observe(p, s, now)
	if len(hot) > 0 {
		for _, u := range s.Units.Items {
			if u.State != "active" || hot[u.PID] == nil {
				continue
			}
			for i := range p.Findings {
				if p.Findings[i].PID == u.PID {
					p.Findings[i].Unit = u.Name
				}
			}
		}
	}
	p.check("startup", s.Startup.Status, s.StartupFiles)
	for _, item := range s.Startup.Items {
		level := Review
		if item.Kind == "pipe" {
			level = High
		}
		p.add(Finding{Rule: "startup." + item.Kind, Level: level, Subject: item.Path, Count: item.Line})
	}
	return hot
}

func (e *Evaluator) identity(p *Plane, s linux.ProbeSample, now time.Time) {
	p.check("accounts", s.Accounts.Status, len(s.Accounts.Items))
	p.check("groups", s.Groups.Status, len(s.Groups.Items))
	p.check("permissions", s.Permissions.Status, len(s.Permissions.Items))
	// Match only a successful login for the exact account in this window.
	// This establishes co-occurrence, not the order of login and change.
	logins := map[string]linux.Login{}
	if s.Logins.Available() {
		for _, event := range s.Logins.Items {
			if event.Success && event.User != "" {
				logins[event.User] = event
			}
		}
	}
	addAccount := func(f Finding) {
		if event, found := logins[f.Subject]; found {
			f.Login = &event
			if f.Rule == "identity.group" || f.Rule == "identity.shell" {
				f.Level = High
			}
		}
		p.add(f)
	}
	var shells []string
	for _, account := range s.Accounts.Items {
		f := Finding{Level: High, Subject: account.Name, Value: fmt.Sprintf("UID %d", account.UID)}
		switch {
		case account.UID == 0 && account.Name != "root":
			f.Rule = "identity.uid0"
		case account.Name == "root" && account.UID != 0:
			f.Rule = "identity.root"
		case account.EmptyField:
			f.Rule = "identity.empty"
		case account.Shell && slices.Contains([]string{"www-data", "daemon", "nobody", "sshd", "mail", "ftp", "bin"}, account.Name):
			f.Rule, f.Level = "identity.shell", Review
		case account.Shell:
			shells = append(shells, account.Name)
			continue
		default:
			continue
		}
		addAccount(f)
	}
	for _, name := range e.users.changes(now, shells, s.Accounts.Status) {
		addAccount(Finding{Rule: "identity.added", Level: Review, Subject: name})
	}
	var members []string
	for _, member := range s.Groups.Items {
		members = append(members, member.Group+" "+member.User)
	}
	for _, membership := range e.groups.changes(now, members, s.Groups.Status) {
		group, user, _ := strings.Cut(membership, " ")
		addAccount(Finding{Rule: "identity.group", Level: Review, Subject: user, Value: group})
	}
	for _, file := range s.Permissions.Items {
		f := Finding{Subject: file.Path, Value: fmt.Sprintf("%04o · UID %d", file.Mode, file.UID), Level: High}
		switch {
		case file.Mode&0002 != 0:
			f.Rule = "permissions.world"
		case file.UID != 0:
			f.Rule = "permissions.owner"
		case file.Path == "/etc/shadow" && file.Mode&0004 != 0:
			f.Rule = "permissions.shadow"
		case file.Mode&0020 != 0:
			f.Rule, f.Level = "permissions.group", Review
		default:
			continue
		}
		p.add(f)
	}
}

func (e *Evaluator) network(p *Plane, s linux.ProbeSample, now time.Time) {
	p.check("listeners", s.Listeners.Status, len(s.Listeners.Items))
	seen := map[string]bool{}
	var external []string
	for _, l := range s.Listeners.Items {
		host, port, err := net.SplitHostPort(l.Address)
		ip, _ := netip.ParseAddr(host)
		if err != nil || ip.Unmap().IsLoopback() {
			continue
		}
		key := strings.ToUpper(l.Protocol) + " " + l.Address
		if seen[key] {
			continue
		}
		seen[key] = true
		// The listening address does not establish public reachability.
		// Port numbers are hints, not proof of the service or its policy.
		if l.Protocol == "tcp" && slices.Contains([]string{"23", "2375", "3306", "5432", "6379", "9200", "11211", "27017"}, port) ||
			l.Protocol == "udp" && port == "11211" {
			p.add(Finding{Rule: "network.sensitive", Level: Review, Subject: key})
		} else {
			external = append(external, key)
		}
	}
	for _, socket := range e.sockets.changes(now, external, s.Listeners.Status) {
		p.add(Finding{Rule: "network.added", Level: Review, Subject: socket})
	}
}
