package alerts

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"portal/internal/identity"
	"portal/internal/store"
	"portal/internal/vault"
)

func setup(t *testing.T) (*Service, identity.Session, *time.Time) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "state", "portal.db")
	k := vault.RandomKey()
	if err := store.Init(root, k, func(tx *store.Tx) error {
		for _, host := range []string{"a", "b"} {
			if err := tx.Put(store.Hosts, host, binding{ID: host, Name: "test-" + host, Revision: 3}); err != nil {
				return err
			}
		}
		for _, role := range []identity.Role{identity.Admin, identity.Operator, identity.Viewer} {
			p := profile(role)
			if err := tx.Put(store.Users, p.ID, p); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(root, k)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	s, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 1, 1, 1, 0, time.UTC)
	s.now = func() time.Time { return now }
	return s, principal(t, identity.Admin), &now
}
func profile(role identity.Role) identity.Profile {
	return identity.Profile{Access: identity.Access{Role: role, Hosts: []string{"a"}}, ID: string(role), Name: string(role), Revision: 1}
}
func principal(t *testing.T, role identity.Role) identity.Session {
	return identity.Session{Context: t.Context(), Profile: profile(role), Device: identity.Device{User: string(role)}}
}

func TestHysteresisAndOutages(t *testing.T) {
	s, admin, now := setup(t)
	report := func() Report { return s.Report(admin.Profile.Access, "", false) }
	send := func(status, reason string, cpu float64, seconds int) {
		t.Helper()
		*now = now.Add(time.Duration(seconds) * time.Second)
		if err := s.Observe(Observation{Host: "a", Revision: 3, At: *now, Status: status, Reason: reason, CPU: cpu, Disk: 99, DiskKnown: false}); err != nil {
			t.Fatal(err)
		}
	}
	high := func() { send("online", "", 91, 20) }
	high()
	for range 4 {
		send("online", "", 95, 2)
	}
	if report().Open != 0 {
		t.Fatal("manual refresh opened alert")
	}
	high()
	send("offline", "timeout", 0, 20)
	high()
	high()
	if report().Open != 0 {
		t.Fatal("missing samples counted as continuous usage")
	}
	high()
	if a := report(); a.Pending != 1 || a.Active[0].Kind != "cpu" || a.Active[0].Checks != 3 {
		t.Fatal(a)
	}
	send("online", "", 85, 20)
	send("online", "", 89, 20)
	send("online", "", 86, 20)
	if report().Open != 1 {
		t.Fatal("premature recovery")
	}
	send("online", "", 85, 20)
	send("offline", "timeout", 0, 20)
	if a := report(); a.Open != 0 || len(a.Recent) != 1 {
		t.Fatal(a)
	}
	send("offline", "unreachable", 0, 20)
	if report().Pending != 1 {
		t.Fatal("outage undetected")
	}
	send("blocked", "host_key", 0, 2)
	if a := report(); a.Pending != 1 || a.Active[0].Kind != "blocked" || a.Active[0].Reason != "host_key" || len(a.Recent) != 2 {
		t.Fatal(a)
	}
	send("blocked", "host_key", 0, 2)
	high()
	if a := report(); a.Open != 0 || len(a.Recent) != 3 {
		t.Fatal(a)
	}
	if err := s.db.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestScopedOperationsAndPersistence(t *testing.T) {
	s, admin, now := setup(t)
	viewer := principal(t, identity.Viewer)
	op := principal(t, identity.Operator)
	ctx := t.Context()
	r := defaults()
	r.Consecutive = 1
	if _, err := s.SetRules(ctx, op, "", r); !errors.Is(err, identity.ErrDenied) {
		t.Fatal(err)
	}
	if _, err := s.SetRules(ctx, admin, "", r); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetRules(ctx, admin, "", r); !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b"} {
		if err := s.Observe(Observation{Host: id, Revision: 3, At: *now, Status: "online", Disk: 93, DiskKnown: true}); err != nil {
			t.Fatal(err)
		}
	}
	a := Target{"a", 3}
	if err := s.Silence(ctx, op, "", a, "", 30); !errors.Is(err, identity.ErrDenied) {
		t.Fatal(err)
	}
	if err := s.Silence(ctx, admin, "", a, "", 31); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := s.Silence(ctx, admin, "", a, "", 30); err != nil {
		t.Fatal(err)
	}
	if err := s.Silence(ctx, admin, "", a, "", 0); !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
	if err := s.Observe(Observation{Host: "a", Revision: 3, At: *now, Status: "blocked", Reason: "credential"}); err != nil {
		t.Fatal(err)
	}
	if a := s.Report(admin.Profile.Access, "", true); a.Open != 3 || a.Pending != 2 || a.Muted != 1 || len(a.Active) > 0 {
		t.Fatal(a)
	}
	v := s.Report(viewer.Profile.Access, "", false)
	if v.Pending != 1 || v.Muted != 1 || len(v.Silences) != 1 || v.Silences[0].By != "" || len(v.Active) != 2 {
		t.Fatal(v)
	}
	id := ""
	for _, record := range v.Active {
		if record.Kind == "blocked" {
			id = record.ID
		}
	}
	if err := s.Acknowledge(ctx, viewer, "", a, id); !errors.Is(err, identity.ErrDenied) {
		t.Fatal(err)
	}
	if err := s.Acknowledge(ctx, op, "", Target{"b", 3}, id); !errors.Is(err, identity.ErrDenied) {
		t.Fatal(err)
	}
	if err := s.Acknowledge(ctx, op, "", Target{"a", 2}, id); !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
	if err := s.Acknowledge(ctx, op, "", a, id); err != nil {
		t.Fatal(err)
	}
	if err := s.Acknowledge(ctx, admin, "", a, id); !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
	resumed, err := New(s.db)
	if err != nil {
		t.Fatal(err)
	}
	resumed.now = s.now
	if a := resumed.Report(admin.Profile.Access, "a", false); a.Open != 2 || a.Acknowledged != 1 || a.Muted != 1 || a.Pending != 0 || a.Rules.Revision != 1 {
		t.Fatal(a)
	}
	*now = now.Add(time.Hour)
	v = resumed.Report(viewer.Profile.Access, "", false)
	if len(v.Silences) != 0 || v.Pending != 1 || v.Acknowledged != 1 {
		t.Fatal(v)
	}
	for _, r := range v.Active {
		if r.By != "" {
			t.Fatal("identity leak")
		}
	}
	if err := resumed.db.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestBoundedHistoryAndTargetChanges(t *testing.T) {
	s, admin, now := setup(t)
	for range 32 {
		for _, status := range []string{"blocked", "online"} {
			*now = now.Add(time.Minute)
			if err := s.Observe(Observation{Host: "a", Revision: 3, Status: status, At: *now}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if a := s.Report(admin.Profile.Access, "a", false); len(a.Recent) != RetainedPerHost || !a.Recent[0].Resolved.Equal(*now) {
		t.Fatal(len(a.Recent))
	}
	if err := s.db.Update(func(tx *store.Tx) error {
		if err := Purge(tx, "a"); err != nil {
			return err
		}
		return tx.Delete(store.Hosts, "a")
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Observe(Observation{Host: "a", Revision: 3, Status: "blocked", At: *now}); err != nil {
		t.Fatal(err)
	}
	s.Delete("a")
	if _, err := store.Read[history](s.db, store.Settings, key("a")); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("orphaned alert", err)
	}
}
