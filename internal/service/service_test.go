package service

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func testManager(t *testing.T, failEnable bool) (Manager, string, *[]string) {
	t.Helper()
	root := t.TempDir()
	calls := []string{}
	m := Manager{root: root, uid: os.Geteuid()}
	for _, dir := range []string{"/usr/local/bin", "/etc/systemd/system", "/var/lib"} {
		if err := os.MkdirAll(m.path(dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"/etc/passwd", "/etc/group"} {
		if err := os.WriteFile(m.path(file), nil, 0644); err != nil {
			t.Fatal(err)
		}
	}
	m.control = func(_ context.Context, args ...string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		switch args[0] {
		case "--version":
			return "systemd 255 (test)", nil
		case "show":
			if args[1] == "--property=ActiveState" {
				return "active", nil
			}
			if args[1] == "--property=LoadState" {
				return "not-found", nil
			}
			return m.path(Unit), nil
		case "is-active":
			return "active", nil
		case "enable":
			if failEnable {
				return "", errors.New("mock service failed to start")
			}
		}
		return "", nil
	}
	bin := filepath.Join(root, "input")
	if err := os.WriteFile(bin, []byte("portal test"), 0755); err != nil {
		t.Fatal(err)
	}
	return m, bin, &calls
}

func TestInstallAndKeepData(t *testing.T) {
	m, bin, calls := testManager(t, false)
	ctx := t.Context()
	if err := m.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Paths().Init("admin", "test password for installer", nil); err != nil {
		t.Fatal(err)
	}
	if err := m.Install(ctx, bin, "1.0", Config{Bind: "::1", Networks: "10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(*calls, "enable --now portal.service") {
		t.Fatal(*calls)
	}
	if err := m.Install(ctx, bin, "1.0", Config{}); !errors.Is(err, ErrInstalled) {
		t.Fatal(err)
	}
	if _, err := m.Manage(ctx, "restart"); err != nil {
		t.Fatal(err)
	}
	if err := m.Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{Binary, Unit, Manifest} {
		if err := requireAbsent(m.path(p)); err != nil {
			t.Fatal(err)
		}
	}
	db, err := m.Paths().Open()
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Verify(); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := m.Install(ctx, bin, "2", Config{}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.path(Binary), []byte("not our binary"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := m.Uninstall(ctx); !errors.Is(err, ErrForeign) {
		t.Fatal("unrecognized file removed", err)
	}
}

func TestInstallFailure(t *testing.T) {
	m, bin, calls := testManager(t, true)
	ctx := t.Context()
	if _, err := m.Paths().Init("admin", "test password for installer", nil); err != nil {
		t.Fatal(err)
	}
	if err := m.Install(ctx, bin, "1.0", Config{}); err == nil {
		t.Fatal("start must fail")
	}
	if !slices.Contains(*calls, "disable --now portal.service") {
		t.Fatal(*calls)
	}
	for _, p := range []string{Binary, Unit, Manifest} {
		if err := requireAbsent(m.path(p)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(m.Paths().Database()); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bin, m.path(Binary)); err != nil {
		t.Fatal(err)
	}
	if err := m.Install(ctx, bin, "1.0", Config{}); !errors.Is(err, ErrForeign) {
		t.Fatal(err)
	}
}

func TestInstallRequiresReadiness(t *testing.T) {
	m, bin, calls := testManager(t, false)
	ctx := t.Context()
	control := m.control
	m.control = func(ctx context.Context, args ...string) (string, error) {
		if args[0] == "is-active" {
			return "activating", nil
		}
		return control(ctx, args...)
	}
	if _, err := m.Paths().Init("admin", "test password for installer", nil); err != nil {
		t.Fatal(err)
	}
	if err := m.Install(ctx, bin, "1.0", Config{}); err == nil {
		t.Fatal("reported success before readiness")
	}
	if !slices.Contains(*calls, "disable --now portal.service") {
		t.Fatal(*calls)
	}
	for _, p := range []string{Binary, Unit, Manifest} {
		if err := requireAbsent(m.path(p)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(m.Paths().Database()); err != nil {
		t.Fatal("lost state", err)
	}
}

func TestUnitValidation(t *testing.T) {
	for _, bad := range []Config{{Bind: "0.0.0.0 --bad"}, {Networks: "10.0.0.0/8\nUser=root"}, {Bind: "fe80::100%eth0"}} {
		if _, err := UnitContent(bad); err == nil {
			t.Fatal("unsafe unit parameter")
		}
	}
	unit, err := UnitContent(Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, need := range []string{"DynamicUser=yes", "LoadCredential=master.key:", "--key-file=%d/master.key", "NoNewPrivileges=yes", "ProtectSystem=strict", "Type=notify"} {
		if !strings.Contains(unit, need) {
			t.Error(need)
		}
	}
	if _, err := exec.LookPath("systemd-analyze"); err != nil {
		t.Skip("systemd-analyze unavailable")
	}
	p := filepath.Join(t.TempDir(), Name)
	// Verify the exact directives with an existing executable stand-in.
	unit = strings.Replace(unit, Binary, "/usr/bin/true", 1)
	if err := os.WriteFile(p, []byte(unit), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), "systemd-analyze", "verify", p).CombinedOutput(); err != nil {
		t.Fatalf("systemd verify: %s (%v)", out, err)
	}
}
