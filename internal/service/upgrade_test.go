package service

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func installedFixture(t *testing.T) (Manager, string, *[]string, record) {
	t.Helper()
	m, bin, calls := testManager(t, false)
	ctx := t.Context()
	if err := m.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Paths().Init("admin", "test password for installer", nil); err != nil {
		t.Fatal(err)
	}
	if err := m.Install(ctx, bin, "first", Config{Bind: "::1", Networks: "10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	old, err := m.readRecord(ctx)
	if err != nil {
		t.Fatal(err)
	}
	next := filepath.Join(m.root, "new-release")
	if err := os.WriteFile(next, []byte("new portal program"), 0700); err != nil {
		t.Fatal(err)
	}
	*calls = nil
	return m, next, calls, old
}

func TestManagedUpgrade(t *testing.T) {
	m, next, calls, old := installedFixture(t)
	ctx := t.Context()
	if _, err := m.Rollback(ctx); !errors.Is(err, ErrNoPrevious) {
		t.Fatal(err)
	}
	bind := "127.0.0.1"
	result, err := m.Upgrade(ctx, next, "second", Changes{Bind: &bind})
	if err != nil || !result.Changed || !result.Active || result.Config.Bind != bind || result.Config.Networks != old.Config.Networks || result.Version != "second" {
		t.Fatal(result, err)
	}
	if !slices.Contains(*calls, "start portal.service") {
		t.Fatal(*calls)
	}
	hist, err := m.journal()
	if err != nil || hist.Before != old || hist.Pending {
		t.Fatal(hist, err)
	}
	if st, err := os.Stat(m.path(hist.backup())); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal(st, err)
	}
	if cur, err := m.readRecord(ctx); err != nil || cur != hist.After {
		t.Fatal(cur, err)
	}
	*calls = nil
	same, err := m.Upgrade(ctx, next, "second", Changes{})
	if err != nil || same.Changed || slices.Contains(*calls, "stop portal.service") {
		t.Fatal(err, *calls)
	}
	state, err := m.Rollback(ctx)
	if err != nil || state.Config != old.Config || state.Version != old.Version || !state.Active {
		t.Fatal(state, err)
	}
	if got, err := m.readRecord(ctx); err != nil || got != old {
		t.Fatal(got, err)
	}
	if _, err := m.Rollback(ctx); !errors.Is(err, ErrNoPrevious) {
		t.Fatal(err)
	}
	if err := requireAbsent(m.path(hist.backup())); err != nil {
		t.Fatal(err)
	}
	db, err := m.Paths().Open()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestProxyDomainUpgrade(t *testing.T) {
	m, next, _, old := installedFixture(t)
	ctx := t.Context()
	domain := "ops.example.org"
	updated, err := m.Upgrade(ctx, next, "second", Changes{ProxyDomains: &domain})
	want := old.Config
	want.ProxyDomains = domain
	if err != nil || updated.Config != want || !updated.Active {
		t.Fatal(updated, err)
	}
	unit, err := os.ReadFile(m.path(Unit))
	if err != nil || !bytes.Contains(unit, []byte(" --proxy-domain="+domain)) {
		t.Fatal("missing proxy domain", err)
	}
	clients := "192.0.2.0/24"
	kept, err := m.Upgrade(ctx, "", "", Changes{Clients: &clients})
	if err != nil || kept.Config.ProxyDomains != domain {
		t.Fatal(kept, err)
	}
	empty := ""
	cleared, err := m.Upgrade(ctx, "", "", Changes{ProxyDomains: &empty})
	if err != nil || cleared.Config.ProxyDomains != "" || cleared.Config.Clients != clients {
		t.Fatal(cleared, err)
	}
	restored, err := m.Rollback(ctx)
	if err != nil || restored.Config != kept.Config {
		t.Fatal(restored, err)
	}
}

func TestUpdateFailureRestoresPriorBinaryUnitAndHistory(t *testing.T) {
	m, next, _, old := installedFixture(t)
	ctx := t.Context()
	networks := "172.16.0.0/12"
	_, err := m.Upgrade(ctx, "", "", Changes{Networks: &networks})
	if err != nil {
		t.Fatal(err)
	}
	before, err := m.readRecord(ctx)
	if err != nil || before.Config.Networks != networks || before.BinarySHA != old.BinarySHA {
		t.Fatal(err, before)
	}
	original := m.control
	pendingFailure := true
	m.control = func(ctx context.Context, args ...string) (string, error) {
		if args[0] == "start" && pendingFailure {
			pendingFailure = false
			return "", errors.New("mocked startup error")
		}
		return original(ctx, args...)
	}
	if _, err := m.Upgrade(ctx, next, "broken", Changes{}); err == nil || !strings.Contains(err.Error(), "previous installation restored") {
		t.Fatal(err)
	}
	if got, err := m.readRecord(ctx); err != nil || got != before {
		t.Fatal(got, err)
	}
	if _, err := m.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := m.readRecord(ctx); err != nil || got != old {
		t.Fatal(got, err)
	}
}

func TestUpdatePreservesInactiveUnitAndCleansOnlyKnownBackups(t *testing.T) {
	m, next, calls, _ := installedFixture(t)
	orig := m.control
	m.control = func(ctx context.Context, args ...string) (string, error) {
		if args[0] == "show" && args[1] == "--property=ActiveState" {
			return "inactive", nil
		}
		return orig(ctx, args...)
	}
	ctx := t.Context()
	networks := ""
	result, err := m.Upgrade(ctx, next, "second", Changes{Networks: &networks})
	if err != nil || result.Active || result.Config.Networks != "" || slices.Contains(*calls, "start portal.service") {
		t.Fatal(err, *calls)
	}
	tr, err := m.journal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Upgrade(ctx, next, "third", Changes{}); err != nil {
		t.Fatal(err)
	}
	if err := requireAbsent(m.path(tr.backup())); err != nil {
		t.Fatal(err)
	}
	tr, err = m.journal()
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{journalPath, tr.backup(), Binary, Unit, Manifest} {
		if err := requireAbsent(m.path(name)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUpdateRefusesForeignFilesAndConcurrentCommands(t *testing.T) {
	m, next, _, _ := installedFixture(t)
	ctx := t.Context()
	lock, err := m.lock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Upgrade(ctx, next, "second", Changes{}); !errors.Is(err, ErrInUse) {
		t.Fatal(err)
	}
	if err := m.Uninstall(ctx); !errors.Is(err, ErrInUse) {
		t.Fatal(err)
	}
	lock.Close()
	if _, err := m.Upgrade(ctx, next, "second", Changes{}); err != nil {
		t.Fatal(err)
	}
	tr, err := m.journal()
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("externally modified")
	for _, name := range []string{Unit, Binary, tr.backup()} {
		p := m.path(name)
		old, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, content, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Rollback(ctx); !errors.Is(err, ErrForeign) {
			t.Fatal(err)
		}
		if err := m.Uninstall(ctx); !errors.Is(err, ErrForeign) {
			t.Fatal(err)
		}
		if raw, err := os.ReadFile(p); err != nil || !bytes.Equal(raw, content) {
			t.Fatal("overwritten", err)
		}
		if err := os.WriteFile(p, old, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInterruptedPublicationRecoveredOnlyWithKnownDigests(t *testing.T) {
	m, next, _, old := installedFixture(t)
	ctx := t.Context()
	if _, err := m.Upgrade(ctx, next, "second", Changes{}); err != nil {
		t.Fatal(err)
	}
	tr, err := m.journal()
	if err != nil {
		t.Fatal(err)
	}
	tr.Pending = true
	if err := m.saveJournal(tr, true); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Manage(ctx, "restart"); !errors.Is(err, ErrPending) {
		t.Fatal(err)
	}
	if err := m.saveRecord(old, true); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := m.readRecord(ctx); err != nil || got != old {
		t.Fatal(err)
	}
}

// Policy changes must not clear the other direction's network constraints.
func TestWebNetworkChanges(t *testing.T) {
	m, next, _, old := installedFixture(t)
	ctx := t.Context()
	clients := "127.0.0.1/32, 2001:db8::/48"
	a, err := m.Upgrade(ctx, "", "", Changes{Clients: &clients})
	if err != nil || a.Config.Clients != clients || a.Config.Networks != old.Config.Networks {
		t.Fatal(a, err)
	}
	data, err := os.ReadFile(m.path(Unit))
	if err != nil || !strings.Contains(string(data), " --web-cidr=127.0.0.1/32,2001:db8::/48 --ssh-cidr=10.0.0.0/8") {
		t.Fatal(string(data), err)
	}
	b, err := m.Upgrade(ctx, next, "second", Changes{})
	if err != nil || b.Config != a.Config {
		t.Fatal(b, err)
	}
	clearWeb := ""
	d, err := m.Upgrade(ctx, "", "", Changes{Clients: &clearWeb})
	if err != nil || d.Config.Clients != "" || d.Config.Networks != old.Config.Networks {
		t.Fatal(d, err)
	}
	restored, err := m.Rollback(ctx)
	if err != nil || restored.Config != b.Config {
		t.Fatal(restored, err)
	}
}
