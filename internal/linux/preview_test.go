package linux

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestServicePreviewPinsIdentityAndDependencies(t *testing.T) {
	a := UnitAction{Name: "app.service", Action: "restart"}
	r := &stub{data: sampleUnit + "Conflicts=other.service\n"}
	preview, unit, err := a.Preview(r)
	if err != nil || len(preview.Steps) != 2 || !slices.Equal(unit.Conflicts, []string{"other.service"}) || !slices.Equal(preview.Commands, []string{"systemctl --no-ask-password --no-pager restart -- app.service"}) {
		t.Fatal(err)
	}
	if r.input != "app.service\n" || r.script != preview.Steps[0].Script || preview.Steps[0].Access != Read || preview.Steps[1].Access != Write || preview.Grant.binding == "" {
		t.Fatal("preview was not read-only or pinned")
	}
	if err := ChangeService(r, a); err != nil || r.script != preview.Steps[1].Script || r.input != preview.Steps[1].Input {
		t.Fatal("preview drift", err)
	}
	b, _ := json.Marshal(preview)
	if strings.Contains(string(b), preview.Grant.binding) || strings.Contains(string(b), "never-include") {
		t.Fatal("preview leaked output or internal binding")
	}
	cmd := command(serviceChange, a.Action, a.Name)
	if _, err := cmd.Confirm(a.Change(), []byte(r.data), 22); !errors.Is(err, ErrProtected) {
		t.Fatal("accepted a service request without a reviewed state", err)
	}
	updated := strings.Replace(r.data, "MemoryCurrent=362144", "MemoryCurrent=0", 1)
	if grant, err := cmd.Confirm(preview.Grant, []byte(updated), 22); err != nil || grant != preview.Grant {
		t.Fatal("telemetry changed permission", err)
	}
	for _, alt := range []string{"Conflicts=another.service", "ActiveState=inactive", "Names=app.service", "FragmentPath=/etc/app.service"} {
		key, _, _ := strings.Cut(alt, "=")
		lines := strings.Split(r.data, "\n")
		for i, line := range lines {
			if strings.HasPrefix(line, key+"=") {
				lines[i] = alt
			}
		}
		if _, err := cmd.Confirm(preview.Grant, []byte(strings.Join(lines, "\n")), 22); !errors.Is(err, ErrChanged) {
			t.Fatal("unreviewed unit change", key, err)
		}
	}
	for _, relation := range []string{"Conflicts", "ConflictedBy", "BoundBy", "ConsistsOf", "RequiredBy", "PropagatesStopTo"} {
		r.data = sampleUnit + relation + "=" + strings.Repeat("x.service ", 80) + "ssh.service\n"
		if _, _, err := a.Preview(r); !errors.Is(err, ErrProtected) {
			t.Fatal("missed protected dependency", relation, err)
		}
		if err := ChangeService(r, a); !errors.Is(err, ErrProtected) {
			t.Fatal("issued protected action", relation, err)
		}
	}
}

func TestCommandPreviewMatchesWireAndSubstitutes(t *testing.T) {
	type previewCase struct {
		response, tool string
		resolve        func(Runner) (CommandPreview, error)
		write          func(Runner) error
	}
	cases := []previewCase{
		{"192.0.2.1\x00\x00Status for the jail: sshd\nbantime: 3600\n\x00\x00\x00", "fail2ban-client",
			func(r Runner) (CommandPreview, error) {
				return (JailChange{Action: "bantime", Expected: "3600", Value: "600"}).Preview(r, "192.0.2.5")
			},
			func(r Runner) error {
				return ChangeJail(r, JailChange{Action: "bantime", Expected: "3600", Value: "600"}, "192.0.2.5")
			}},
	}
	for _, data := range []string{
		"22\x00ufw\x00Status: active\n443/tcp ALLOW IN 10.1.0.0/16\n",
		"22\x00firewalld\x00public\x00443/tcp\x00\x00public",
		"22\x00firewalld\x00public\x00\x00443/tcp\x00public",
		"22\x00firewalld\x00public\x00443/tcp\x00443/tcp\x00public",
	} {
		s, err := parseFirewall([]byte(data))
		if err != nil {
			t.Fatal(err)
		}
		a := FirewallChange{Backend: s.Backend, Version: s.Version, Action: "remove", FirewallRule: s.Rules[0]}
		tool := "firewall-cmd"
		if a.Backend == "ufw" {
			tool = "ufw"
		}
		cases = append(cases, previewCase{data, tool, func(r Runner) (CommandPreview, error) { return a.Preview(r, 22) }, func(r Runner) error { return ChangeFirewall(r, a, 22) }})
	}
	for _, tc := range cases {
		f := fakeOps{t: t, dir: t.TempDir(), response: tc.response}
		f.record(t, tc.tool, false)
		preview, err := tc.resolve(f)
		if err != nil {
			t.Fatal(err)
		}
		if len(preview.Steps) < 2 || preview.Steps[0].Access != Read || preview.Steps[1].Access != Write {
			t.Fatal("missing preflight")
		}
		if tc.tool != "fail2ban-client" && (len(preview.Steps) != 3 || preview.Steps[2] != preview.Steps[0]) {
			t.Fatal("missing readback")
		}
		if err := tc.write(f); err != nil && !errors.Is(err, ErrPartial) {
			t.Fatal(err)
		}
		calls := strings.Split(strings.TrimSuffix(f.calls(), "\n"), "\n")
		for i := range calls {
			calls[i] = tc.tool + " " + calls[i]
		}
		if !slices.Equal(calls, preview.Commands) {
			t.Fatalf("preview differs from execution: %q, got %q", preview.Commands, calls)
		}
	}
}
