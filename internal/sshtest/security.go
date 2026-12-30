package sshtest

import (
	"fmt"
	"strings"
	"time"
)

type SecurityScenario int

const (
	Correlated SecurityScenario = iota
	Quiet
	Restricted
	AccountChange
	Exposed
)

// Posture is a synthetic, already filtered security observation. It uses
// documentation addresses only. The test SSH server never runs the script.
func Posture(now time.Time, scenario SecurityScenario) string {
	var out, events strings.Builder
	emit := func(name, rows string) {
		code := 0
		if scenario == Restricted && (name == "logins" || name == "policy") {
			rows, code = "", 77
		}
		fmt.Fprintf(&out, "%s\x00%s\x00%d\x00", name, rows, code)
	}
	fmt.Fprintf(&events, "%d +0000\njournal\n", now.Unix())
	if scenario == Correlated {
		incident(&events, now)
	}
	if scenario == AccountChange {
		fmt.Fprintf(&events, "%d.000000 Accepted publickey backup 192.0.2.6\n", now.Add(-time.Minute).Unix())
	}
	emit("logins", events.String())
	emit("policy", "permitrootlogin prohibit-password\npasswordauthentication no\npermitemptypasswords no\n")
	units := "nginx.service active 535 normal\nssh.service active 433 normal\ncron.service active 512 normal\npostgresql.service active 636 normal\n"
	enabled := "nginx.service\ncron.service\nbackup.timer\n"
	startup := "files 4\n"
	accounts := "root 0 0 1\ndeploy 1001 0 1\nwww-data 33 0 0\npostgres 112 0 0\nnobody 65534 0 0\n"
	listeners := "tcp 0.0.0.0:443\ntcp [::]:22\nudp 127.0.0.1:53\n"
	if scenario == Correlated {
		units += "cache-sync.service active 617 temporary\n"
		enabled += "cache-sync.service\n"
		startup = "cron.d/cleanup 8 temporary\n" + startup
	}
	if scenario == Correlated || scenario == Exposed {
		listeners += "tcp 0.0.0.0:6379\n"
	}
	if scenario == AccountChange {
		accounts += "backup 0 0 1\n"
	}
	emit("units", units)
	emit("enabled", enabled)
	emit("threads", fmt.Sprintf("11111111-2222-3333-4444-555555555555 %.2f 100\n535 535 1284 1202 202\n535 539 1304 5096 201\n636 636 3000 1000 500\n", float64(now.UnixMilli())/1000))
	emit("startup", startup)
	emit("accounts", accounts)
	emit("group_members", "root root\nsudo deploy\n")
	emit("permissions", "passwd 0 644\nshadow 0 640\ngroup 0 644\nsudoers 0 440\ncron.d 0 755\nssh/sshd_config 0 644\n")
	emit("listeners", listeners)
	out.WriteString("end")
	return out.String()
}

func incident(events *strings.Builder, now time.Time) {
	for i, n := range []int{1, 2, 0, 3, 1, 0, 2, 7, 5, 2, 1, 3, 0, 1, 0} {
		at := now.Add(time.Duration(i-15) * time.Minute)
		for j := range n {
			ip := "198.51.100.27"
			if i < 7 {
				ip = "203.0.113.8"
			}
			fmt.Fprintf(events, "%d.000000 Failed password - %s\n", at.Add(time.Duration(j+1)*time.Second).Unix(), ip)
		}
		if i == 2 || i == 6 || i == 10 || i == 12 || i == 14 {
			ip := "192.0.2.9"
			if i == 12 {
				ip = "198.51.100.27"
			}
			fmt.Fprintf(events, "%d.100000 Accepted publickey deploy %s\n", at.Add(40*time.Second).Unix(), ip)
		}
	}
}
