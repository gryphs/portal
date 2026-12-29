package identity

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"portal/internal/store"
)

func TestSessionTimerCancelsWithoutSweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now
		s := &Service{now: now, sessions: newSessions(now)}
		defer s.Close()
		p := Profile{ID: "limited", Access: Access{Role: Operator, ExpiresAt: now().Add(40 * time.Minute)}}
		a, token, err := s.sessions.create(p, ip, "app", now())
		if err != nil || !a.Deadline().Equal(now().Add(IdleTimeout)) {
			t.Fatal(err)
		}
		time.Sleep(25 * time.Minute)
		if err := s.Touch(a.ID); err != nil {
			t.Fatal(err)
		}
		time.Sleep(6 * time.Minute)
		synctest.Wait()
		current, err := s.Lookup(token)
		if err != nil || !current.Deadline().Equal(p.ExpiresAt) || a.Context.Err() != nil {
			t.Fatal("obsolete idle timeout", err)
		}
		time.Sleep(9 * time.Minute)
		synctest.Wait()
		if a.Context.Err() == nil {
			t.Fatal("active session survived access expiry")
		}
		if _, err := s.Lookup(token); !errors.Is(err, ErrExpired) {
			t.Fatal(err)
		}
		if _, _, err := s.sessions.create(p, ip, "app", now()); !errors.Is(err, ErrExpired) {
			t.Fatal("created session on expired grant", err)
		}

		p.ExpiresAt = time.Time{}
		a, _, err = s.sessions.create(p, ip, "app", now())
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(IdleTimeout)
		synctest.Wait()
		if a.Context.Err() == nil {
			t.Fatal("idle timer did not close session")
		}

		a, _, err = s.sessions.create(p, ip, "app", now())
		if err != nil {
			t.Fatal(err)
		}
		for now().Before(a.Created.Add(AbsoluteTimeout)) {
			if err := s.Touch(a.ID); err != nil {
				t.Fatal(err)
			}
			time.Sleep(15 * time.Minute)
		}
		synctest.Wait()
		if a.Context.Err() == nil {
			t.Fatal("active session exceeded hard timeout")
		}
	})
}

func TestTimedGrantLifecycle(t *testing.T) {
	s, now := testService(t)
	admin, _ := signIn(t, s)
	if b, err := json.Marshal(admin.Profile); err != nil || strings.Contains(string(b), "expiresAt") {
		t.Fatal("empty deadline on legacy permanent profile", err)
	}
	for _, access := range []Access{{Role: Admin, ExpiresAt: now.Add(time.Hour)}, {Role: Viewer, ExpiresAt: *now}, {Role: Operator, ExpiresAt: now.Add(-time.Hour)}} {
		if err := s.db.View(func(tx *store.Tx) error { return access.normalize(tx, *now, time.Time{}) }); !errors.Is(err, ErrExpiry) {
			t.Fatal("accepted invalid expiry", err)
		}
	}
	until := now.Add(time.Minute)
	offset := time.FixedZone("local", 8*3600)
	p, err := s.Create(admin, ip, "temporary", testPassword, Access{Role: Viewer, AllHosts: true, ExpiresAt: until.In(offset)})
	if err != nil || !p.ExpiresAt.Equal(until) || p.ExpiresAt.Location() != time.UTC {
		t.Fatal(err)
	}
	grant := AccessChange{Access: Access{Role: Viewer, AllHosts: true}}
	edit := func() error { return s.Edit(admin, ip, p.ID, p.Revision, &grant) }
	if err := edit(); !errors.Is(err, ErrExpiry) {
		t.Fatal("silent upgrade to permanent", err)
	}
	a, token, err := s.Login(p.Name, testPassword, "", ip, "test")
	if err != nil || !a.Deadline().Equal(until) {
		t.Fatal(err)
	}
	*now = until
	if err := s.Touch(a.ID); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
	if _, err := s.Lookup(token); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
	if _, _, err := s.Login(p.Name, testPassword, "", ip, "test"); !errors.Is(err, ErrAuth) {
		t.Fatal(err)
	}
	grant.ExpiresAt = now.Add(8 * time.Hour)
	if err := edit(); err != nil {
		t.Fatal(err)
	}
	p.Revision++
	b, _, err := s.Login(p.Name, testPassword, "", ip, "test")
	if err != nil || !b.HardLimit().Equal(grant.ExpiresAt) {
		t.Fatal(err)
	}
	grant.ClearExpiry = true
	if err := edit(); !errors.Is(err, ErrExpiry) {
		t.Fatal("accepted both clearExpiry and timestamp", err)
	}
	grant.ExpiresAt = time.Time{}
	if err := edit(); err != nil || b.Context.Err() == nil {
		t.Fatal("existing login not revoked", err)
	}
	events, err := s.db.Events(0, 10, func(e store.Event) bool { return e.Action == "user.expiry" })
	if err != nil || len(events) != 3 || events[0].Target != "temporary permanent" || events[2].Target != "temporary "+until.Format(time.RFC3339Nano) {
		t.Fatal("missing history", err)
	}
}
