package linux

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

type localRunner struct{ ctx context.Context }

func (l localRunner) Run(c Command) ([]byte, error) {
	plan, err := c.Prepare(22)
	if err != nil {
		return nil, err
	}
	if plan.Change != (Change{}) {
		return nil, ErrProtected
	}
	cmd := exec.CommandContext(l.ctx, "/bin/sh", "-c", plan.Script)
	cmd.Stdin = strings.NewReader(plan.Input)
	out, err := cmd.Output()
	if exit, ok := err.(*exec.ExitError); ok {
		return nil, &ExecError{Status: exit.ExitCode()}
	}
	if len(out) > plan.Limit {
		return nil, ErrFormat
	}
	return out, err
}

func TestCollectOnLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}
	r := localRunner{t.Context()}
	s, err := Collect(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.CPU < 0 || s.CPU > 100 || s.Cores == 0 || s.RAM.Total == 0 || s.Root.Total == 0 || s.Hostname == "" || s.Uptime == 0 {
		t.Fatal("missing or invalid live metrics")
	}
	if !bootIDPattern.MatchString(s.bootID) {
		t.Log("no usable boot ID; full samples only")
		return
	}
	warm, err := Collect(r, &s)
	if err != nil || warm.factsAt != s.factsAt || warm.Kernel != s.Kernel || warm.OS != s.OS || warm.Cores != s.Cores ||
		!warm.At.After(s.At) || warm.Root.Total == 0 || warm.RAM.Total == 0 {
		t.Fatal("warm metadata or dynamic counters", err)
	}
	s.factsAt = s.factsAt.Add(-factsTTL)
	s.Hostname = "old metadata"
	refresh, err := Collect(r, &s)
	if err != nil || refresh.factsAt != refresh.At || refresh.Hostname != warm.Hostname {
		t.Fatal("expired metadata", err)
	}
	// A mismatched boot must produce a full two-point measurement in one
	// request. No change to the test host or its real boot ID is needed.
	s = refresh
	s.bootID = "00000000-0000-0000-0000-000000000000"
	s.ticks.total = ^uint64(0)
	s.Hostname = "previous boot"
	reboot, err := Collect(r, &s)
	if err != nil || reboot.factsAt != reboot.At || reboot.bootID != warm.bootID || reboot.Hostname != warm.Hostname {
		t.Fatal("reused metadata across simulated reboot", err)
	}
}

func TestSnapshotParser(t *testing.T) {
	parts := []string{
		"cpu 100 0 50 850 0 0 0 0 10 5\neth0: 100 0 0 0 0 0 0 0 200",
		"1234.56 567.23",
		"MemTotal: 1024 kB\nMemAvailable: 256 kB\nSwapTotal: 0 kB",
		"0.10 0.30 1.5 2/128 1742",
		"node-01\n6.8\nx86_64",
		"PRETTY_NAME=\"Test OS\"",
		"2\nmodel name  : CPU example",
		"Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/vda 100 30 60 34% /\n/dev/vdb 50 0 50 0% /data center\noverlay 100 30 60 34% /containers/x",
		"boot",
		"cpu 120 0 55 925 0 0 0 0 50 20\nlo: 600 0 0 0 0 0 0 0 800\neth0: 200 0 0 0 0 0 0 0 600",
	}
	s, err := parseSnapshot([]byte(strings.Join(parts, "\x00")), nil, time.Now(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if s.CPU != 25 || s.Memory != 75 || s.Disk != 33.3 || s.Rx != 50 || s.Tx != 200 || s.Processes != 128 || s.Uptime != 1234 || s.Cores != 2 || s.Load[1] != 0.30 || s.RAM.Total != 1<<20 || s.OS != "Test OS" || s.Processor != "CPU example" {
		t.Fatalf("bad snapshot %+v", s)
	}
	if len(s.Mounts) != 2 || s.Mounts[1].Path != "/data center" {
		t.Fatal(s.Mounts)
	}
	if _, err := parseSnapshot(bytes.Repeat([]byte{0}, 9), nil, time.Now(), 0); !errors.Is(err, ErrFormat) {
		t.Fatal(err)
	}
	if finite("NaN") != 0 || finite("-Inf") != 0 || delta(1, 2) != 0 {
		t.Fatal("nonfinite or reset")
	}
}

func TestMountPathsAreLiteral(t *testing.T) {
	const prefix = "/dev/vda   100  40 60 40%   "
	var raw strings.Builder
	paths := []string{"/data one", "/data  one", "/data / two ", "/escaped\\040name", "/unknown?", "/sys", "/var/../test", "/repeat"}
	for _, path := range append(paths, "/repeat", "/bad\tpath", "/bad\rpath") {
		raw.WriteString(prefix + path + "\n")
	}
	raw.WriteString("device with spaces 100 40 60 40% /ambiguous\n")
	mounts, _ := parseMounts(raw.String())
	if len(mounts) != len(paths) {
		t.Fatal(mounts)
	}
	for i, m := range mounts {
		if m.Path != paths[i] || m.CanInspect != (i < 3) {
			t.Fatalf("unexpected path or scan permission %+v", m)
		}
	}
}

func TestMetricDeltaAndFallback(t *testing.T) {
	const boot = "11111111-2222-3333-4444-555555555555"
	at := time.Now().Add(-20 * time.Second)
	prev := &Snapshot{bootID: boot, factsAt: at, Hostname: "host", Cores: 4, ticks: counters{1000, 850, 100, 200}}
	prev.At = at
	fields := []string{"delta", "20.1 0", "MemTotal: 42 kB\nMemAvailable: 32 kB", "1 2 3 4/50", "cached", "", "",
		"/dev/vda 40 20 20 50% /", boot, "cpu 120 0 55 925\neth0: 200 0 0 0 0 0 0 0 600"}
	parse := func() (Snapshot, error) {
		return parseSnapshot([]byte(strings.Join(fields, "\x00")), prev, at.Add(20*time.Second), time.Second)
	}
	s, err := parse()
	if err != nil || s.CPU != 25 || s.Rx != 5 || s.Tx != 20 || s.Hostname != "host" || s.Processes != 50 || s.Root.Percent != 50 {
		t.Fatal("incorrect delta", err)
	}
	fields[8] = "00000000-2222-3333-4444-555555555555"
	if _, err := parse(); !errors.Is(err, ErrFormat) {
		t.Fatal("mismatched boot accepted")
	}
	fields[8] = boot
	r := &stub{data: strings.Join(fields, "\x00")}
	prev.factsAt = at.Add(-factsTTL)
	if _, err := Collect(r, prev); !errors.Is(err, ErrFormat) || r.input != "delta\n"+boot+"\n" {
		t.Fatal("expired facts accepted", err)
	}
	prev.bootID = "unexpected\ninput"
	if _, err := Collect(r, prev); !errors.Is(err, ErrFormat) || r.input != "initial\n\n" {
		t.Fatal("untrusted boot identity sent back", err)
	}
}
