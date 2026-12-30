package linux

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type fakeOps struct {
	t        *testing.T
	response string
	after    string
	dir      string
}

func (f fakeOps) Run(c Command) ([]byte, error) {
	plan, err := c.Prepare(22)
	if err != nil {
		return nil, err
	}
	script := plan.Script
	if strings.Contains(script, "portal:firewall\n") || strings.Contains(script, "portal:security\n") {
		if _, err := os.Stat(filepath.Join(f.dir, "calls")); err == nil && f.after != "" {
			return []byte(f.after), nil
		}
		return []byte(f.response), nil
	}
	// The operation can see only temporary stand-ins for firewall tools.
	replaced := strings.Replace(script, "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "PATH="+f.dir, 1)
	if replaced == script {
		f.t.Fatal("unisolated script")
	}
	replaced = strings.ReplaceAll(replaced, "/etc/default/ufw", filepath.Join(f.dir, "settings"))
	cmd := exec.CommandContext(f.t.Context(), "/bin/sh", "-c", replaced)
	cmd.Stdin = strings.NewReader(plan.Input)
	output, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return nil, &ExecError{Status: exit.ExitCode()}
		}
	}
	return output, err
}

func (f fakeOps) record(t *testing.T, tool string, simulateFailure bool) {
	body := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + quote(filepath.Join(f.dir, "calls")) + "\n"
	if tool == "fail2ban-client" {
		body += "if [ \"$1\" = get ]; then echo 3600; fi\n"
	}
	if simulateFailure {
		body += "if [ \"$1\" = --permanent ]; then exit 1; fi\n"
	}
	if err := os.WriteFile(filepath.Join(f.dir, tool), []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
}
func (f fakeOps) calls() string {
	b, err := os.ReadFile(filepath.Join(f.dir, "calls"))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(b)
}

func TestUFWChange(t *testing.T) {
	f := fakeOps{t: t, dir: t.TempDir(), response: "2222\x00ufw\x00Status: active\n22/tcp ALLOW IN Anywhere\n22/tcp (v6) ALLOW IN Anywhere (v6)\n443/tcp ALLOW IN 10.1.0.0/16\n100:120/tcp DENY IN Anywhere\nOpenSSH ALLOW IN Anywhere\n"}
	f.after = strings.Replace(f.response, "443/tcp ALLOW IN 10.1.0.0/16\n", "", 1)
	f.record(t, "ufw", false)
	state, err := Firewall(f)
	if err != nil || len(state.Rules) != 3 || !state.Active || state.SSHPort != 2222 {
		t.Fatal(state, err)
	}
	action := FirewallChange{Backend: "ufw", Action: "remove", Version: state.Version, FirewallRule: state.Rules[0]}
	if err := ChangeFirewall(f, action, 10022); !errors.Is(err, ErrProtected) {
		t.Fatal(err)
	}
	action.Port = 2222
	if err := ChangeFirewall(f, action, 10022); !errors.Is(err, ErrProtected) {
		t.Fatal(err)
	}
	action.Port = 10022
	if err := ChangeFirewall(f, action, 10022); !errors.Is(err, ErrProtected) {
		t.Fatal(err)
	}
	action.FirewallRule = state.Rules[2]
	if err := ChangeFirewall(f, action, 10022); err != nil {
		t.Fatal(err)
	}
	calls := f.calls()
	want := "delete allow from 10.1.0.0/16 to any port 443 proto tcp\n"
	if calls != "--dry-run "+want+want {
		t.Fatal(calls)
	}
	f.response += "443/udp ALLOW IN Anywhere\n"
	if err := ChangeFirewall(f, action, 10022); !errors.Is(err, ErrChanged) {
		t.Fatal(err)
	}
	if calls != f.calls() {
		t.Fatal("applied stale rules")
	}
}

func TestFirewalldReadbackWithoutRollback(t *testing.T) {
	f := fakeOps{t: t, dir: t.TempDir(), response: "22\x00firewalld\x00public\x0080/tcp 443/tcp\x00443/tcp\x00public (active)"}
	f.after = strings.Replace(f.response, "80/tcp 443/tcp", "80/tcp 443/tcp 8443/tcp", 1)
	f.record(t, "firewall-cmd", true)
	s, err := Firewall(f)
	if err != nil || len(s.Rules) != 2 || s.Rules[0].Permanent || !s.Rules[1].Permanent {
		t.Fatal(s, err)
	}
	a := FirewallChange{Backend: s.Backend, Action: "add", Version: s.Version, FirewallRule: FirewallRule{Port: 8443, Protocol: "tcp", Source: "any", Policy: "allow"}}
	var mismatch *FirewallMismatch
	if err := ChangeFirewall(f, a, 22); !errors.As(err, &mismatch) || !errors.Is(err, ErrPartial) || !mismatch.Runtime || mismatch.Permanent {
		t.Fatal(err)
	}
	want := "--zone=public --add-port=8443/tcp\n--permanent --zone=public --add-port=8443/tcp\n"
	if calls := f.calls(); calls != want {
		t.Fatal(calls)
	}
	for _, src := range []string{"any;bad", "10.0.0.1/24", "not-a-host", "0.0.0.0/0", "-bad", "::/0"} {
		if _, err := normalizeSource(src); !errors.Is(err, ErrInput) {
			t.Fatal(src, err)
		}
	}
}

func TestSecurityReport(t *testing.T) {
	f := fakeOps{t: t, dir: t.TempDir(), response: "192.0.2.1\x00permitrootlogin prohibit-password\npasswordauthentication no\nmaxauthtries 3\n\x00Status for the jail: sshd\n|- Total failed: 10\n|- Total banned: 5\n`- Banned IP list: 198.51.100.1 2001:db8::1\nbantime: 3600\nmaxretry: 3\n\x00tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nss\n\x00user pts/1\n\x00SELinux Enforcing"}
	f.record(t, "fail2ban-client", false)
	s, err := Security(f)
	if err != nil || s.SSH.PermitRootLogin != "prohibit-password" || s.SSH.MaxAuthTries != 3 || len(s.Listeners) != 1 || !s.Fail2Ban.Active || s.Fail2Ban.BanTime != 3600 || s.Fail2Ban.TotalFailed != 10 || len(s.Fail2Ban.Banned) != 2 {
		t.Fatal(s, err)
	}
	for _, addr := range []string{"192.0.2.1", "192.0.2.2"} {
		if err := ChangeJail(f, JailChange{Action: "banip", Value: addr}, "192.0.2.2"); !errors.Is(err, ErrProtected) {
			t.Fatal(err)
		}
	}
	if err := ChangeJail(f, JailChange{Action: "unbanip", Value: "198.51.100.1"}, "192.0.2.2"); err != nil {
		t.Fatal(err)
	}
	if err := ChangeJail(f, JailChange{Action: "bantime", Expected: "3600", Value: "1800"}, "192.0.2.2"); err != nil {
		t.Fatal(err)
	}
	if f.calls() != "set sshd unbanip 198.51.100.1\nget sshd bantime\nset sshd bantime 1800\n" {
		t.Fatal(f.calls())
	}
}

func TestBanRequiresKnownManagementAddresses(t *testing.T) {
	const known = "192.0.2.1"
	a := JailChange{Action: "banip", Value: "192.0.2.2"}
	state := SecurityReport{Peer: known, Fail2Ban: Jail{Active: true, HasBanList: true}}
	for _, raw := range []string{"", "?", "::", "0.0.0.0", "224.1.1.1", "::ffff:0.0.0.0", "2001:db8::1%eth0", "::ffff:192.0.2.2"} {
		state.Peer = known
		if err := a.check(state, raw); !errors.Is(err, ErrProtected) {
			t.Errorf("accepted browser source %q", raw)
		}
		state.Peer = raw
		if err := a.check(state, known); !errors.Is(err, ErrProtected) {
			t.Errorf("accepted SSH source %q", raw)
		}
	}
	state.Peer = "::ffff:192.0.2.1"
	if err := a.check(state, "::1"); err != nil {
		t.Fatal("blocked a known local address", err)
	}
}

func TestFirewallRequiresExplicitScope(t *testing.T) {
	r := &stub{data: "22\x00ufw\x00Status: active\n"}
	a := FirewallChange{Backend: "ufw", Action: "add", Version: digest([]byte(r.data)), FirewallRule: FirewallRule{Port: 443, Protocol: "tcp", Policy: "allow"}}
	for _, source := range []string{"", " ", "\t"} {
		a.Source = source
		if err := ChangeFirewall(r, a, 22); !errors.Is(err, ErrInput) || r.script != "" {
			t.Fatal("omitted source broadened a rule", err)
		}
	}
	for _, data := range []string{"22\x00ufw\x00Status: active\x00extra", "22\x00firewalld\x00--help\x00\x00\x00invalid"} {
		r.data = data
		if _, err := Firewall(r); !errors.Is(err, ErrFormat) {
			t.Fatal(err)
		}
	}
}

func TestUFWFamilyScope(t *testing.T) {
	const prefix = "2222\x00ufw\x00Status: active\n"
	const v4 = "8443/tcp ALLOW IN Anywhere\n"
	const v6 = "8443/tcp (v6) ALLOW IN Anywhere (v6)\n"
	for _, tc := range []struct {
		lines, mode, family string
		editable            bool
	}{
		{v4, "ipv4", "ipv4", true},
		{v4, "dual", "dual", false},
		{v6, "dual", "dual", false},
		{v4 + v6, "dual", "dual", true},
		{v4 + v6, "dual", "ipv4", false},
		{v4 + v6, "unknown", "dual", false},
		{v4 + v6, "ipv4", "ipv4", false},
		{v4 + v6 + v6, "dual", "dual", false},
		{v4 + "8443/tcp (v6) ALLOW IN Anywhere\n", "dual", "dual", false},
		{v4 + "8443/tcp (v6) ALLOW IN Anywhere (v6) # managed\n", "dual", "dual", false},
	} {
		s, err := parseFirewall([]byte(prefix + tc.lines + "\x00" + tc.mode))
		if err != nil || len(s.Rules) != strings.Count(tc.lines, "\n") {
			t.Fatal(tc, s.Rules, err)
		}
		a := FirewallChange{Backend: "ufw", Action: "remove", Version: s.Version, FirewallRule: FirewallRule{Port: 8443, Protocol: "tcp", Source: "any", Policy: "allow", Family: tc.family}}
		cmd, err := a.resolve(s)
		if (err == nil) != tc.editable {
			t.Fatalf("wrong scope %+v: %v", tc, err)
		}
		if !tc.editable {
			continue
		}
		if cmd.args[5] != tc.family {
			t.Fatalf("unbound family %+v", cmd)
		}
		if _, err := cmd.Confirm(a.Change(), []byte(prefix+tc.lines+"\x00"+tc.mode), 22); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUFWOnlyApplyApprovedFamilies(t *testing.T) {
	const rules = "8443/tcp ALLOW IN Anywhere\n8443/tcp (v6) ALLOW IN Anywhere (v6)\n"
	const prefix = "2222\x00ufw\x00Status: active\n"
	for _, config := range []string{"IPV6=yes\n", "IPV6=no\n", "IPV6=yes\nIPV6=no\n", ""} {
		f := fakeOps{t: t, dir: t.TempDir(), response: prefix + rules + "\x00dual", after: prefix + "\x00dual"}
		path, err := exec.LookPath("awk")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, filepath.Join(f.dir, "awk")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(f.dir, "settings"), []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		f.record(t, "ufw", false)
		s, err := Firewall(f)
		if err != nil || len(s.Rules) != 2 || s.Rules[0].Family != "ipv4" || s.Rules[1].Family != "ipv6" {
			t.Fatal(s, err)
		}
		a := FirewallChange{Action: "remove", Backend: "ufw", Version: s.Version, FirewallRule: s.Rules[0]}
		a.Family = s.Rules[0].ChangeFamily
		err = ChangeFirewall(f, a, 22)
		want := "--dry-run delete allow 8443/tcp\n"
		if config == "IPV6=yes\n" {
			if err != nil {
				t.Fatal(err)
			}
			want += "delete allow 8443/tcp\n"
		} else if !errors.Is(err, ErrChanged) {
			t.Fatal("unconfirmed family", config, err)
		}
		if got := f.calls(); got != want {
			t.Fatal(got)
		}
	}
}

func TestFirewalldRemovalAndReadback(t *testing.T) {
	const before = "2222\x00firewalld\x00public\x008443/tcp\x008443/tcp\x00public"
	for _, tc := range []struct {
		result  string
		failure bool
		want    error
	}{
		{"2222\x00firewalld\x00public\x00\x008443/tcp\x00public", true, ErrPartial},
		{before, false, ErrPartial},
		{"2222\x00firewalld\x00public\x00\x00\x00public", false, nil},
		{"2222\x00firewalld\x00other\x00\x00\x00other", false, ErrUncertain},
		{"invalid", false, ErrUncertain},
	} {
		f := fakeOps{t: t, dir: t.TempDir(), response: before, after: tc.result}
		f.record(t, "firewall-cmd", tc.failure)
		s, err := Firewall(f)
		if err != nil {
			t.Fatal(err)
		}
		a := FirewallChange{Backend: s.Backend, Action: "remove", Version: s.Version, FirewallRule: s.Rules[0]}
		if err := ChangeFirewall(f, a, 22); !errors.Is(err, tc.want) {
			t.Fatalf("%v: %v", tc, err)
		}
		if got := f.calls(); got != "--zone=public --remove-port=8443/tcp\n--permanent --zone=public --remove-port=8443/tcp\n" {
			t.Fatal(got)
		}
	}
}

func TestJailParameterRequiresExactPreviousValue(t *testing.T) {
	const prefix = "192.0.2.1\x00\x00Status for the jail: sshd\nBanned IP list: \n"
	const suffix = "\x00\x00\x00"
	f := fakeOps{t: t, dir: t.TempDir(), response: prefix + "bantime: -1\nmaxretry: 4\n" + suffix}
	f.record(t, "fail2ban-client", false)
	state, err := Security(f)
	if err != nil || !state.Fail2Ban.HasMaxRetry || state.Fail2Ban.MaxRetry != 4 || !state.Fail2Ban.HasBanTime || state.Fail2Ban.BanTime != -1 {
		t.Fatal(state, err)
	}
	for _, change := range []JailChange{
		{Action: "bantime", Value: "600"},
		{Action: "bantime", Value: "600", Expected: "600"},
		{Action: "maxretry", Value: "5", Expected: "04"},
		{Action: "maxretry", Value: "5", Expected: "10"},
		{Action: "banip", Value: "192.0.2.10", Expected: "1"},
	} {
		if err := ChangeJail(f, change, "192.0.2.5"); err == nil {
			t.Fatalf("accepted stale or invalid change %+v", change)
		}
	}
	if _, err := os.Stat(filepath.Join(f.dir, "calls")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected set")
	}
	change := JailChange{Action: "bantime", Expected: "-1", Value: "600"}
	cmd, err := change.plan(f, "192.0.2.5")
	if err != nil {
		t.Fatal(err)
	}
	grant := change.Change("")
	if got, err := cmd.Confirm(grant, []byte(f.response), 22); err != nil || got != grant {
		t.Fatal("old value not bound", err)
	}
	for _, modified := range []string{"", "bantime: invalid", "bantime: -1\nbantime: -1", "bantime: 300"} {
		if _, err := cmd.Confirm(grant, []byte(prefix+modified+suffix), 22); !errors.Is(err, ErrChanged) {
			t.Fatal("stale live read accepted", modified, err)
		}
	}
	// The substitute now reports 3600, simulating a change after the
	// same-connection check but just before the set call.
	if err := ChangeJail(f, change, "192.0.2.5"); !errors.Is(err, ErrChanged) || f.calls() != "get sshd bantime\n" {
		t.Fatal(err, f.calls())
	}
}

func TestFirewalldSinglePortNeverOverlapsRange(t *testing.T) {
	const prefix = "22\x00firewalld\x00public\x00"
	for _, tc := range []struct {
		runtime, permanent string
		unknown            bool
	}{
		{"443/tcp", "400-500/tcp", false},
		{"443-444/tcp", "443/tcp", false},
		{"400-443/tcp 443/tcp", "", false},
		{"443/tcp", "443/tcp 443/tcp", true},
		{"443/tcp", "500-400/tcp", true},
		{"invalid", "443/tcp", true},
	} {
		s, err := parseFirewall([]byte(prefix + tc.runtime + "\x00" + tc.permanent + "\x00public"))
		if err != nil || s.UnknownPorts != tc.unknown || s.PermanentPorts != tc.permanent || len(s.Rules) != 1 {
			t.Fatal("incomplete scope", tc, s, err)
		}
		a := FirewallChange{Backend: "firewalld", Version: s.Version, FirewallRule: s.Rules[0]}
		for _, action := range []string{"add", "remove"} {
			a.Action = action
			if _, err := a.resolve(s); !errors.Is(err, ErrRuleScope) {
				t.Fatal("ambiguous port was actionable", tc, action, err)
			}
		}
		if !tc.unknown {
			a.Action = "add"
			a.Protocol = "udp"
			if _, err := a.resolve(s); err != nil {
				t.Fatal("unrelated protocol rejected", err)
			}
		}
	}
	// A range created by another client after preflight must not count
	// as success just because the original standalone port disappeared.
	f := fakeOps{t: t, dir: t.TempDir(), response: prefix + "443/tcp 443/sctp 80-90/udp\x00\x00public", after: prefix + "400-450/tcp\x00\x00public"}
	f.record(t, "firewall-cmd", false)
	s, err := Firewall(f)
	if err != nil || s.UnknownPorts || len(s.Rules) != 1 {
		t.Fatal(err)
	}
	a := FirewallChange{Backend: "firewalld", Action: "remove", Version: s.Version, FirewallRule: s.Rules[0]}
	if err := ChangeFirewall(f, a, 22); !errors.Is(err, ErrUncertain) {
		t.Fatal("unconfirmed removal", err)
	}
}

func TestUFWAdditionCannotReplacePolicy(t *testing.T) {
	s, err := parseFirewall([]byte("22\x00ufw\x00Status: active\n8443/tcp DENY IN Anywhere\n8443/tcp (v6) DENY IN Anywhere (v6)\n\x00dual"))
	if err != nil {
		t.Fatal(err)
	}
	a := FirewallChange{Backend: "ufw", Action: "add", Version: s.Version, FirewallRule: FirewallRule{Port: 8443, Protocol: "tcp", Source: "any", Policy: "allow", Family: "dual"}}
	if _, err := a.resolve(s); !errors.Is(err, ErrRuleScope) {
		t.Fatal("adding the opposite policy did not require a separate decision", err)
	}
}

func TestSecurityRejectsIncompleteReports(t *testing.T) {
	const prefix = "192.0.2.1\x00\x00Status for the jail: sshd\nbantime: 4294967296\n"
	const list = "Banned IP list: 192.0.2.2"
	const listener = "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
	for _, lines := range []string{
		"Currently banned: 0\n" + list,
		"Currently banned: 2\n" + list,
		"Currently banned: unknown\n" + list,
		"Currently banned: 1\nCurrently banned: 1\n" + list,
		list + "\n" + list,
		list + " ::ffff:192.0.2.2",
		list + " invalid",
		"Currently banned: 0",
	} {
		s, err := parseSecurity([]byte(prefix + lines + "\x00\x00\x00"))
		if err != nil || s.Fail2Ban.HasBanList || len(s.Fail2Ban.Banned) != 0 {
			t.Fatalf("incomplete list %q: %+v %v", lines, s.Fail2Ban, err)
		}
		for _, action := range []string{"banip", "unbanip"} {
			a := JailChange{Action: action, Value: "192.0.2.2"}
			if !errors.Is(a.check(s, "192.0.2.3"), ErrChanged) {
				t.Fatalf("allowed %s for %q", action, lines)
			}
		}
	}
	for _, tc := range []struct {
		raw   string
		valid bool
		count int
	}{
		{"ss\n", true, 0}, {listener + "ss\n", true, 1},
		{"", false, 0}, {"ss\n" + listener, false, 0}, {listener, false, 0},
		{listener + "invalid\nss\n", false, 0},
	} {
		s, err := parseSecurity([]byte(prefix + "Currently banned: 1\n" + list + "\x00" + tc.raw + "\x00\x00"))
		if err != nil || s.HasSS != tc.valid || len(s.Listeners) != tc.count || !s.Fail2Ban.HasBanList || !s.Fail2Ban.HasBanTime || s.Fail2Ban.BanTime != 4294967296 {
			t.Fatalf("report for %q: %+v %v", tc.raw, s, err)
		}
	}
}

func TestSecurityScriptIgnoresFailedTools(t *testing.T) {
	dir := t.TempDir()
	for name, stub := range map[string]string{
		"sshd":            "echo 'permitrootlogin no'; exit 1",
		"ss":              "echo 'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*'; exit 1",
		"fail2ban-client": "echo 'Status for the jail: sshd'; exit 1",
		"who":             "exit 0", "head": "exit 0", "getenforce": "echo test",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+stub+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/usr/bin/grep", filepath.Join(dir, "grep")); err != nil {
		t.Fatal(err)
	}
	plan, err := command(security).Prepare(22)
	if err != nil {
		t.Fatal(err)
	}
	isolated := strings.Replace(plan.Script, "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "PATH="+dir, 1)
	if isolated == plan.Script {
		t.Fatal("unisolated script")
	}
	out, err := exec.CommandContext(t.Context(), "/bin/sh", "-c", isolated).Output()
	if err != nil {
		t.Fatal(err)
	}
	s, err := parseSecurity(out)
	if err != nil || s.HasSS || len(s.Listeners) != 0 || s.Fail2Ban.Active || s.SSH.PermitRootLogin != "" || s.MAC != "SELinux test" {
		t.Fatal(s, err)
	}
}

func TestUFWReservesUneditableNumericTargets(t *testing.T) {
	const prefix = "22\x00ufw\x00Status: active\nLogging: on (low)\nDefault: deny (incoming)\nTo Action From\n-- ------ ----\nOpenSSH ALLOW IN Anywhere\n"
	for _, tc := range []struct {
		line string
		udp  bool
	}{
		{"8443/tcp LIMIT IN Anywhere", false},
		{"8443/tcp (v6) REJECT IN Anywhere (v6)", false},
		{"8443/tcp on eth0 ALLOW IN Anywhere", false},
		{"8443/tcp DENY IN example", false},
		{"8443/tcp ALLOW IN", false},
		{"8443 ALLOW IN Anywhere", true},
		{"8000:8443/tcp ALLOW IN Anywhere", false},
		{"8443,9443/tcp ALLOW IN Anywhere", false},
		{"8000:8500,9443 ALLOW IN Anywhere", true},
	} {
		s, err := parseFirewall([]byte(prefix + tc.line + "\n\x00dual"))
		if err != nil || s.UnknownPorts || len(s.Rules) != 0 {
			t.Fatal(tc, s, err)
		}
		a := FirewallChange{Backend: "ufw", Action: "add", Version: s.Version, FirewallRule: FirewallRule{Port: 8443, Protocol: "tcp", Source: "any", Policy: "allow", Family: "dual"}}
		if _, err := a.resolve(s); !errors.Is(err, ErrRuleScope) {
			t.Errorf("unmanaged rule %q: %v", tc.line, err)
		}
		a.Protocol = "udp"
		if _, err := a.resolve(s); errors.Is(err, ErrRuleScope) != tc.udp || !tc.udp && err != nil {
			t.Errorf("unrelated protocol %q: %v", tc.line, err)
		}
		a.Protocol = "tcp"
		a.Port = 8501
		if _, err := a.resolve(s); err != nil {
			t.Errorf("unrelated port %q: %v", tc.line, err)
		}
	}
	s, err := parseFirewall([]byte(prefix + "8443/tcp DENY OUT Anywhere\n8443:8000/tcp ALLOW IN Anywhere\n\x00dual"))
	if err != nil || !s.UnknownPorts || len(s.PortRanges) != 0 {
		t.Fatal(s, err)
	}

	// The initial standalone rule disappears during the write, but the
	// same port is still covered by a policy our editor cannot represent.
	f := fakeOps{t: t, dir: t.TempDir(), response: prefix + "8443/tcp ALLOW IN 192.0.2.1\n\x00dual", after: prefix + "8443/tcp LIMIT IN Anywhere\n\x00dual"}
	f.record(t, "ufw", false)
	s, err = Firewall(f)
	if err != nil || len(s.Rules) != 1 {
		t.Fatal(s, err)
	}
	a := FirewallChange{Backend: "ufw", Action: "remove", Version: s.Version, FirewallRule: s.Rules[0]}
	if err := ChangeFirewall(f, a, 22); !errors.Is(err, ErrUncertain) {
		t.Fatal("unconfirmed removal", err)
	}
}
