package linux

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const sampleUnit = `Id=app.service
Names=app.service app-current.service
ActiveState=active
SubState=running
LoadState=loaded
UnitFileState=enabled
FragmentPath=/usr/lib/systemd/system/app.service
Type=notify
User=www-data
DynamicUser=yes
MainPID=442
Restart=always
NRestarts=0
MemoryCurrent=362144
MemoryPeak=[not set]
TasksCurrent=18446744073709551615
CPUUsageNSec=15237000000
CanReload=yes
Requires=system.slice network.target
WantedBy=multi-user.target
TriggeredBy=app.timer app.socket
Environment=SECRET=never-include
ExecStart=never-include
`

func TestInspectService(t *testing.T) {
	r := &stub{data: sampleUnit}
	d, err := InspectService(r, "app-current.service")
	if err != nil || d.Name != "app.service" || d.MainPID != 442 || !d.CanReload || !d.Dynamic || d.Protected || len(d.Requires) != 2 || len(d.Aliases) != 1 || d.Truncated {
		t.Fatal(d, err)
	}
	if d.Restarts == nil || *d.Restarts != 0 || d.Memory == nil || *d.Memory != 362144 || d.CPUSeconds == nil || *d.CPUSeconds != 15.237 || d.MemoryPeak != nil || d.Tasks != nil {
		t.Fatal(d)
	}
	if len(d.TriggeredBy) != 2 || d.TriggeredBy[0] != "app.socket" || !strings.Contains(r.script, "-p TriggeredBy") {
		t.Fatal(d.TriggeredBy)
	}
	raw, _ := json.Marshal(d)
	if strings.Contains(string(raw), "never-include") || strings.Contains(r.script, "ExecStart") || strings.Contains(r.script, "Environment") || strings.Contains(string(raw), ":null") {
		t.Fatal("unexpected data", string(raw))
	}
	for _, bad := range []string{"-g.service", "*.service", "unit@.service", "../ssh.service", "x.service;false", "app.socket", "app.service\n"} {
		r.script = ""
		if _, err := InspectService(r, bad); !errors.Is(err, ErrInput) || r.script != "" {
			t.Fatal(bad, err)
		}
	}
	for raw, want := range map[string]error{
		"LoadState=not-found\n":          ErrMissing,
		"Id=app.service":                 ErrFormat,
		sampleUnit + "Names=app.service": ErrFormat,
		sampleUnit + "bad line":          ErrFormat,
		strings.ReplaceAll(sampleUnit, "app.service", "other.service"): ErrChanged,
	} {
		r.data = raw
		if _, err := InspectService(r, "app.service"); !errors.Is(err, want) {
			t.Fatal(raw, err)
		}
	}
}

func TestUnitAliasProtection(t *testing.T) {
	for _, tc := range []struct {
		name, show, action string
		want               error
	}{
		{"app-current.service", sampleUnit, "stop", ErrChanged},
		{"app.service", strings.Replace(sampleUnit, "app-current.service", "sshd.service", 1), "restart", ErrProtected},
		{"app-current.service", strings.ReplaceAll(sampleUnit, "app.service", "ssh.service"), "disable", ErrProtected},
		{"app.service", strings.Replace(sampleUnit, "app-current.service", strings.Repeat("a.service ", 70)+"portal.service", 1), "stop", ErrProtected},
		{"app.service", strings.Replace(sampleUnit, "CanReload=yes", "CanReload=no", 1), "reload", ErrUnsupported},
		{"app.service", "unexpected", "stop", ErrFormat},
	} {
		r := &stub{data: tc.show}
		err := ChangeService(r, UnitAction{Name: tc.name, Action: tc.action})
		if !errors.Is(err, tc.want) || strings.Contains(r.script, "portal:service-change") {
			t.Fatal(tc.name, err)
		}
	}
}

func TestDangerousServiceStarts(t *testing.T) {
	for _, name := range []string{"systemd-poweroff.service", "systemd-reboot.service", "systemd-suspend.service",
		"systemd-fsck@home.service", "shutdown.service", "rescue.service", "emergency.service", "firewalld.service", "ufw.service"} {
		r := &stub{data: name + " loaded inactive dead Internal\n\x00" + name + " static\n"}
		units, err := Services(r)
		if err != nil || len(units) != 1 || units[0].Manageable || !units[0].Protected {
			t.Errorf("unsafe service controls for %q", name)
		}
		for _, action := range []string{"start", "enable", "stop", "restart", "reload", "disable"} {
			r.script = ""
			if err := ChangeService(r, UnitAction{name, action}); !errors.Is(err, ErrProtected) || r.script != "" {
				t.Errorf("sent a command for %q %q: %v", action, name, err)
			}
			if _, err := command(serviceChange, action, name).Prepare(22); !errors.Is(err, ErrProtected) {
				t.Errorf("prepared unsafe command %q %q: %v", action, name, err)
			}
		}
	}
	r := &stub{data: strings.Replace(sampleUnit, "app-current.service", strings.Repeat("a.service ", 70)+"systemd-halt.service", 1)}
	if err := ChangeService(r, UnitAction{"app.service", "start"}); !errors.Is(err, ErrProtected) || strings.Contains(r.script, "service-change") {
		t.Fatal("late alias bypassed protection", err)
	}
	r.data = strings.Replace(sampleUnit, "LoadState=loaded", "LoadState=bad-setting", 1)
	if err := ChangeService(r, UnitAction{"app.service", "start"}); !errors.Is(err, ErrChanged) {
		t.Fatal(err)
	}
}
