package linux

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

type localRunner struct{ ctx context.Context }

func (l localRunner) Run(script string, in io.Reader, limit int) ([]byte, error) {
	cmd := exec.CommandContext(l.ctx, "/bin/sh", "-c", script)
	cmd.Stdin = in
	out, err := cmd.Output()
	if len(out) > limit {
		return nil, ErrFormat
	}
	return out, err
}

func TestCommandArgumentRoundTrip(t *testing.T) {
	arg := "a's data \"quote\" $PATH * ; & >\nsecond"
	got, err := (localRunner{t.Context()}).Run(command(`printf '%s' "$1"`, arg), nil, 1024)
	if err != nil || string(got) != arg {
		t.Fatal(err, string(got))
	}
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
	if _, err := Collect(r, &s); err != nil {
		t.Fatal(err)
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
