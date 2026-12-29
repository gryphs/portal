package linux

import (
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"portal/internal/remote"
)

func TestLocalProcessDetails(t *testing.T) {
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("requires Linux procfs")
	}
	pid := strconv.Itoa(os.Getpid())
	r := localRunner{t.Context()}
	d, err := InspectProcess(r, pid, "")
	if err != nil || d.PID != uint64(os.Getpid()) || d.Parent != uint64(os.Getppid()) || d.UID != uint64(os.Geteuid()) || d.Threads == 0 || d.RSS == nil || !IsSHA256(d.Version) {
		t.Fatal(d, err)
	}
	if _, err := InspectProcess(r, pid, d.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectProcess(r, pid, strings.Repeat("0", 64)); !errors.Is(err, ErrProcessChanged) {
		t.Fatal(err)
	}
}

func TestProcessSnapshot(t *testing.T) {
	parts := []string{"621 11 22 0", `Name: worker ) test
Pid: 43
PPid: 20
State: R (running)
Uid: 0 123 0 0
Gid: 0 456 0 0
Threads: 2
VmRSS: 512 kB
VmHWM: 1000 kB
VmSwap: 0 kB
VmSize: 18446744073709551614 kB
nonvoluntary_ctxt_switches: 62
`, "read_bytes: 4096\nwrite_bytes: 0", "app.service\n", "16.95", "100", "boot-test-identifier", "621 111 22 2"}
	r := &stub{data: strings.Join(parts, "\x00")}
	d, err := InspectProcess(r, "43", "")
	if err != nil || d.PID != 43 || d.UID != 123 || d.GID != 456 || d.Parent != 20 || d.Name != "worker ) test" || d.Threads != 2 || d.State != "R" || d.Nice != 2 || d.Service != "app.service" {
		t.Fatal(d, err)
	}
	if d.Age == nil || *d.Age != 10 || d.CPUSeconds == nil || *d.CPUSeconds != 1.33 || d.RSS == nil || *d.RSS != 524288 || d.Virtual != nil || d.Swap == nil || *d.Swap != 0 || d.Read == nil || *d.Read != 4096 || d.Written == nil || *d.Written != 0 || d.Preemptions == nil || *d.Preemptions != 62 {
		t.Fatal(d)
	}
	raw, _ := json.Marshal(d)
	if strings.Contains(string(raw), "boot-test-identifier") || strings.Contains(r.script, "cmdline") || strings.Contains(r.script, "environ") {
		t.Fatal("excess data")
	}
	// Missing permissions or unavailable tools must not look like zero values.
	parts[2], parts[3], parts[5] = "", "../app.service", ""
	r.data = strings.Join(parts, "\x00")
	if p, err := InspectProcess(r, "43", d.Version); err != nil || p.Service != "" || p.Read != nil || p.CPUSeconds != nil || p.Age != nil {
		t.Fatal(p, err)
	}
	parts[6] = "other-boot"
	r.data = strings.Join(parts, "\x00")
	if _, err := InspectProcess(r, "43", d.Version); !errors.Is(err, ErrProcessChanged) {
		t.Fatal(err)
	}
	parts[7] = "730 1 1 0"
	r.data = strings.Join(parts, "\x00")
	if _, err := InspectProcess(r, "43", ""); !errors.Is(err, ErrProcessChanged) {
		t.Fatal(err)
	}
	for _, pid := range []string{"0", "-1", "1e5", "024", "2;true", "1/../2", "2147483648"} {
		r.script = ""
		if _, err := InspectProcess(r, pid, ""); !errors.Is(err, ErrInput) || r.script != "" {
			t.Fatal(pid, err)
		}
	}
	r.err = &remote.ExecError{Status: 66}
	if _, err := InspectProcess(r, "43", ""); !errors.Is(err, ErrProcessChanged) {
		t.Fatal(err)
	}
}
