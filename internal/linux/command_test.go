package linux

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestCommandBoundary(t *testing.T) {
	for _, cmd := range []Command{
		{}, command(255), command(services, ""), command(metrics, "initial", "delta"),
		command(processInfo, "2; true"), command(processInfo, "01"), command(processInfo, "0"),
		command(systemLog, "system", "-1"), command(systemLog, "/etc/passwd", "1"),
		command(journal, "1", "8", "1h", "journal", ""), command(journal, "1", "7", "--help", "journal", ""),
		command(journal, "10", "0", "7d", "kernel", "ssh.service"), command(journal, "10", "7", "1h", "journal", "*"),
		command(diskUsage, "/tmp\nx"), command(diskUsage, "/sys/test"), command(diskUsage, "/tmp/.."),
		command(largeFiles, "/tmp", "1048577"), command(largeFiles, "/tmp", "1", "x", "x", "x", "x"),
		command(serviceInfo, "--bad.service"), command(serviceChange, "restart", "sshd.service"),
		command(serviceChange, "stop", "dbus.service"), command(serviceChange, "kill", "app.service"),
		command(serviceChange, "start", "a.service\x00"), command(serviceChange, "start", "a.service; echo x"),
		command(jailChange, "banip", "192.0.2.9\n", ""), command(jailChange, "maxretry", "1", "4"),
		command(jailChange, "banip", "192.0.2.9 192.0.2.10", ""), command(jailChange, "restart", "sshd", ""),
		command(jailChange, "maxretry", "5", ""), command(jailChange, "bantime", "600", "-1\n"),
		command(changeUFW, "add", "deny", "10022", "tcp", "any", "dual"),
		command(changeUFW, "remove", "allow", "22", "tcp", "any", "dual"),
		command(changeUFW, "remove", "allow", "443", "tcp", "any"),
		command(changeUFW, "remove", "allow", "443", "tcp", "any", "ipv6"),
		command(changeUFW, "add", "allow", "443", "tcp", "10.0.0.1", "dual"),
		command(changeUFW, "reset", "deny", "443", "tcp", "any", "dual"),
		command(changeUFW, "add", "deny", "443", "tcp", "", "dual"), command(changeUFW, "add", "deny", "0443", "tcp", "any", "dual"),
		command(changeFirewalld, "--all;bad", "53/udp", "remove", "yes", "yes"),
		command(changeFirewalld, "public", "11888/tcp", "add", "yes", "yes"),
		command(changeFirewalld, "public", "443/tcp", "add", "yes", "maybe"),
		command(changeFirewalld, "public", "443/tcp", "add", "no", "no"),
	} {
		if p, err := cmd.Prepare(10022); err == nil || p != (Plan{}) {
			t.Errorf("unexpected wire data for %#v", cmd)
		}
	}
}

func TestCommandArgumentRoundTrip(t *testing.T) {
	arg := " /tmp/数据 'a' \"quote\" $PATH * ; & > $(printf sentinel) \\tail  "
	// Exercise the exact parameter reader with an inert test-only script.
	for _, args := range [][]string{{arg}, {"1", "7", "1 hour ago", "journal", ""}} {
		input := strings.Join(args, "\n") + "\n"
		script := program(`printf '%s\n' "$@"`, len(args))
		run := func(s string) (string, error) {
			cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", script)
			cmd.Stdin = strings.NewReader(s)
			got, err := cmd.Output()
			return string(got), err
		}
		if got, err := run(input); err != nil || got != input {
			t.Fatal(err, got)
		}
		if got, err := run(strings.TrimSuffix(input, "\n")); err == nil || got != "" {
			t.Fatal("ran with truncated arguments", err)
		}
	}
	path := strings.TrimSpace(arg)
	a, err := command(diskUsage, path).Prepare(22)
	if err != nil {
		t.Fatal(err)
	}
	b, err := command(diskUsage, "/").Prepare(22)
	if err != nil || a.Script != b.Script || strings.Contains(a.Script, path) || a.Input != path+"\n" {
		t.Fatal("argument affected shell source")
	}
}

func TestWritePlans(t *testing.T) {
	for _, tc := range []struct {
		write, read Command
		change      Change
	}{
		{command(serviceChange, "start", "app.service"), command(serviceInfo, "app.service"), Change{Action: "service.start", Resource: "app.service"}},
		{command(jailChange, "maxretry", "5", "4"), command(security), Change{Action: "jail.maxretry", Resource: "5", binding: "4"}},
		{command(changeUFW, "add", "allow", "443", "tcp", "any", "dual"), command(firewall), Change{Action: "firewall.add", Resource: "ufw allow 443/tcp any dual"}},
		{command(changeFirewalld, "public", "53/udp", "remove", "yes", "no"), command(firewall), Change{Action: "firewall.remove", Resource: "firewalld allow 53/udp any"}},
	} {
		p, err := tc.write.Prepare(10022)
		if err != nil || p.Change != tc.change || p.Prerequisite != tc.read || p.CacheTTL != 0 ||
			p.Limit < 1 || p.Limit > 64<<10 || p.Timeout <= 0 || p.Timeout > 90*time.Second {
			t.Fatalf("bad plan for %v: %v", tc.change, err)
		}
	}
}

func TestUnknownManagementPathPreventsChange(t *testing.T) {
	r := &stub{data: "\x00ufw\x00Status: active\n"}
	a := FirewallChange{FirewallRule: FirewallRule{Port: 8443, Policy: "allow", Protocol: "tcp", Source: "any", Family: "dual"}, Action: "add", Backend: "ufw", Version: digest([]byte(r.data))}
	if err := ChangeFirewall(r, a, 22); !errors.Is(err, ErrProtected) || strings.Contains(r.script, "ufw-change") {
		t.Fatal(err)
	}
	r.data = "192.0.2.1\x00\x00Status for the jail: sshd\x00\x00\x00"
	if err := ChangeJail(r, JailChange{Action: "banip", Value: "192.0.2.2"}, "unknown"); !errors.Is(err, ErrProtected) || strings.Contains(r.script, "fail2ban-change") {
		t.Fatal(err)
	}
}

func TestConfirmFirewallZoneFlagsAndVersion(t *testing.T) {
	reply := []byte("22\x00firewalld\x00public\x0080/tcp\x00\x00public zone data")
	change := FirewallChange{Backend: "firewalld", Action: "add", Version: digest(reply), FirewallRule: FirewallRule{Port: 80, Protocol: "tcp", Source: "any", Policy: "allow"}}
	grant := change.Change()
	good := command(changeFirewalld, "public", "80/tcp", "add", "no", "yes")
	if got, err := good.Confirm(grant, reply, 22); err != nil || got != grant {
		t.Fatal("did not confirm permanent rule", err)
	}
	for _, cmd := range []Command{
		command(changeFirewalld, "other", "80/tcp", "add", "no", "yes"),
		command(changeFirewalld, "public", "80/tcp", "add", "yes", "yes"),
		command(changeFirewalld, "public", "80/tcp", "add", "yes", "no"),
	} {
		if _, err := cmd.Confirm(grant, reply, 22); !errors.Is(err, ErrChanged) {
			t.Fatal("approved different scope", err)
		}
	}
	change.Version = strings.Repeat("0", 64)
	if _, err := good.Confirm(change.Change(), reply, 22); !errors.Is(err, ErrChanged) {
		t.Fatal("ignored approved version", err)
	}
}

func TestCatalogueIntegrity(t *testing.T) {
	// Pin each wire program independently of the dispatch table. A new
	// operation must declare its work class, input shape and caching policy.
	cases := []struct {
		cmd    Command
		source string
		class  Workload
		ttl    time.Duration
	}{
		{command(metrics, "initial", ""), sampleScript, Sample, 0},
		{command(services), systemdCheck + serviceList, Query, 2 * time.Second},
		{command(serviceInfo, "app.service"), systemdCheck + serviceDetails, Query, time.Second},
		{command(serviceChange, "restart", "app.service"), systemdCheck + serviceWrite, Mutation, 0},
		{command(processes), processList, Query, time.Second},
		{command(processInfo, "1"), processDetail, Query, 0},
		{command(systemLog, "auth", "10"), fileLogScript, Inspection, 0},
		{command(journal, "10", "7", "1h", "journal", ""), journalScript, Inspection, 0},
		{command(diskUsage, "/"), duScript, Scan, 0},
		{command(largeFiles, "/tmp", "1"), largeScript, Scan, 0},
		{command(security), securityScript, Inspection, 0},
		{command(network), networkScript, Inspection, 0},
		{command(securityProbe), probeScript, Inspection, 0},
		{command(jailChange, "maxretry", "5", "4"), jailWrite, Mutation, 0},
		{command(firewall), firewallRead, Inspection, 0},
		{command(changeUFW, "add", "allow", "443", "tcp", "any", "dual"), ufwChange, Mutation, 0},
		{command(changeFirewalld, "public", "443/tcp", "add", "yes", "yes"), firewalldChange, Mutation, 0},
	}
	shells := []string{"/bin/sh"}
	if bash, err := exec.LookPath("bash"); err == nil {
		shells = append(shells, bash)
	}
	seen := map[opcode]bool{}
	for _, tc := range cases {
		c := tc.cmd
		seen[c.op] = true
		access := Read
		if tc.class == Mutation {
			access = Write
		}
		p, err := c.Prepare(22)
		if err != nil || p.Access != access || p.Change.Access() != access || p.Script != program(tc.source, c.argc) || p.Workload != tc.class || p.CacheTTL != tc.ttl ||
			p.Limit < 1 || p.Limit > 8<<20 || p.Timeout <= 0 || p.Timeout > 90*time.Second ||
			strings.Count(p.Input, "\n") != c.argc || (tc.class == Mutation) != (p.Change != Change{}) {
			t.Errorf("unsafe command definition %d: %v", c.op, err)
		}
		// Syntax-check both the login shell invocation and the quoted
		// program, including the stdin reader. No maintenance command runs.
		inner := strings.TrimSuffix(strings.TrimPrefix(p.Script, "exec /bin/sh -c '"), "' portal")
		inner = strings.ReplaceAll(inner, "'\\''", "'")
		if !strings.HasPrefix(inner, preamble) || !strings.HasSuffix(inner, tc.source) {
			t.Fatalf("unexpected wrapper for command %d", c.op)
		}
		for _, shell := range shells {
			for _, source := range []string{p.Script, inner} {
				if out, err := exec.CommandContext(t.Context(), shell, "-n", "-c", source).CombinedOutput(); err != nil {
					t.Errorf("syntax for command %d in %s: %v %s", c.op, shell, err, out)
				}
			}
		}
		for _, n := range []int{c.argc - 1, c.argc + 1} {
			bad := c
			bad.argc = n
			if p, err := bad.Prepare(22); err == nil || p != (Plan{}) {
				t.Errorf("accepted wrong argument count for %d", c.op)
			}
		}
		for i := range c.args {
			bad := c
			bad.args[i] += "\nextra"
			if p, err := bad.Prepare(22); err == nil || p != (Plan{}) {
				t.Errorf("accepted additional input for %d", c.op)
			}
		}
	}
	if len(seen) != int(opcodeCount)-1 {
		t.Fatal("incomplete command coverage")
	}
}

func TestChangeAccess(t *testing.T) {
	for _, action := range []string{"mkdir", "create", "edit", "delete", "rename", "chmod"} {
		if (FileChange{Action: action, Path: "/example"}).Change().Access() != Write {
			t.Fatal("unclassified file operation", action)
		}
	}
	source, dest := RelayChanges("/src", "/dest", strings.Repeat("a", 64))
	if source.Access() != Read || dest.Access() != Write || UploadChange("/path", 1, "").Access() != Write {
		t.Fatal("transfer directions")
	}
	for _, unknown := range []Change{{Action: "file.relay", Resource: "/path"}, {Action: "file.other", Resource: "/path"}, {Action: "service.kill", Resource: "svc.service"}, {Resource: "unknown"}} {
		if unknown.Access() != "" {
			t.Fatal("unclassified grant accepted")
		}
	}
}
