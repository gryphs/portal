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
		command(jailChange, "banip", "192.0.2.9\n"), command(jailChange, "maxretry", "1"),
		command(jailChange, "banip", "192.0.2.9 192.0.2.10"), command(jailChange, "restart", "sshd"),
		command(changeUFW, "add", "deny", "10022", "tcp", "any"),
		command(changeUFW, "remove", "allow", "22", "tcp", "any"),
		command(changeUFW, "reset", "deny", "443", "tcp", "any"),
		command(changeUFW, "add", "deny", "443", "tcp", ""), command(changeUFW, "add", "deny", "0443", "tcp", "any"),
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
		{command(jailChange, "maxretry", "5"), command(security), Change{Action: "jail.maxretry", Resource: "5"}},
		{command(changeUFW, "add", "allow", "443", "tcp", "any"), command(firewall), Change{Action: "firewall.add", Resource: "ufw allow 443/tcp any"}},
		{command(changeFirewalld, "public", "53/udp", "remove", "yes", "no"), command(firewall), Change{Action: "firewall.remove", Resource: "firewalld allow 53/udp any"}},
	} {
		p, err := tc.write.Prepare(10022)
		if err != nil || p.Change != tc.change || p.Prerequisite != tc.read || p.CacheTTL != 0 ||
			p.Limit < 1 || p.Limit > 64<<10 || p.Timeout <= 0 || p.Timeout > 90*time.Second {
			t.Fatalf("bad plan for %v: %v", tc.change, err)
		}
		if err := exec.CommandContext(t.Context(), "/bin/sh", "-n", "-c", p.Script).Run(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUnknownManagementPathPreventsChange(t *testing.T) {
	r := &stub{data: "\x00ufw\x00Status: active\n"}
	a := FirewallChange{FirewallRule: FirewallRule{Port: 8443, Policy: "allow", Protocol: "tcp", Source: "any"}, Action: "add", Backend: "ufw", Version: digest([]byte(r.data))}
	if err := ChangeFirewall(r, a, 22); !errors.Is(err, ErrProtected) || strings.Contains(r.script, "ufw-change") {
		t.Fatal(err)
	}
	r.data = "192.0.2.1\x00\x00Status for the jail: sshd\x00\x00\x00"
	if err := ChangeJail(r, JailChange{"banip", "192.0.2.2"}, "unknown"); !errors.Is(err, ErrProtected) || strings.Contains(r.script, "fail2ban-change") {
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
