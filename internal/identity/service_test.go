package identity

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"portal/internal/store"
	"portal/internal/vault"
)

const (
	testPassword = "correct test passphrase for one platform"
	ip           = "192.0.2.7"
)

func testService(t *testing.T) (*Service, *time.Time) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "state", "portal.db")
	k := vault.RandomKey()
	seed, err := Owner("Admin", testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Init(p, k, seed); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(p, k)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	s := New(db)
	t.Cleanup(s.Close)
	now := time.Unix(1800000000, 0).UTC()
	s.now = func() time.Time { return now }
	return s, &now
}

func signIn(t *testing.T, s *Service) (Session, string) {
	t.Helper()
	who, cookie, err := s.Login("Admin", testPassword, "", ip, "Test client")
	if err != nil {
		t.Fatal(err)
	}
	if !who.ValidCSRF(who.CSRF) || who.ValidCSRF(cookie) || who.ValidCSRF("") {
		t.Fatal("csrf")
	}
	body, err := json.Marshal(who)
	if err != nil || strings.Contains(string(body), testPassword) || strings.Contains(string(body), cookie) || strings.Contains(string(body), "Digest") {
		t.Fatal("session contains secrets")
	}
	return who, cookie
}

func TestSessionLifecycle(t *testing.T) {
	s, now := testService(t)
	who, cookie := signIn(t, s)
	if _, err := s.Lookup(who.ID); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
	*now = now.Add(IdleTimeout - time.Second)
	if _, err := s.Lookup(cookie); err != nil {
		t.Fatal(err)
	}
	// Polling alone is not activity.
	*now = now.Add(time.Second)
	s.Sweep()
	if who.Context.Err() == nil {
		t.Fatal("expired session still active")
	}
	if _, err := s.Lookup(cookie); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
	who, cookie = signIn(t, s)
	for now.Before(who.Created.Add(AbsoluteTimeout)) {
		if err := s.Touch(who.ID); err != nil {
			t.Fatal(err)
		}
		*now = now.Add(IdleTimeout / 2)
	}
	if _, err := s.Lookup(cookie); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
	who, cookie = signIn(t, s)
	if err := s.Revoke(who, who.ID, ip); err != nil {
		t.Fatal(err)
	}
	if who.Context.Err() == nil {
		t.Fatal("revocation not propagated")
	}
	if _, err := s.Lookup(cookie); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
}

func TestMFALifecycle(t *testing.T) {
	s, now := testService(t)
	who, _ := signIn(t, s)
	enroll, err := s.BeginMFA(who, ip, testPassword)
	if err != nil || !strings.HasPrefix(enroll.QR, "data:image/png;base64,") {
		t.Fatal(err)
	}
	if _, err := s.FinishMFA(who, ip, "111"); !errors.Is(err, ErrEnrollment) {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(enroll.Secret, *now)
	if err != nil {
		t.Fatal(err)
	}
	codes, err := s.FinishMFA(who, ip, code)
	if err != nil || len(codes) != 8 || who.Context.Err() == nil {
		t.Fatal(err)
	}
	login := func(code string) (Session, error) {
		p, _, err := s.Login("admin", testPassword, code, ip, "")
		return p, err
	}
	if _, err := login(""); !errors.Is(err, ErrMFA) {
		t.Fatal(err)
	}
	if _, err := login(code); !errors.Is(err, ErrAuth) {
		t.Fatal("reused enrollment code", err)
	}
	*now = now.Add(time.Minute)
	next, _ := totp.GenerateCode(enroll.Secret, *now)
	if _, err := login(next); err != nil {
		t.Fatal(err)
	}
	if _, err := login(next); !errors.Is(err, ErrAuth) {
		t.Fatal("reused totp", err)
	}
	who, err = login(codes[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := login(codes[0]); !errors.Is(err, ErrAuth) {
		t.Fatal("reused recovery", err)
	}
	if err := s.DisableMFA(who, ip, testPassword, codes[1]); err != nil {
		t.Fatal(err)
	}
	if who.Context.Err() == nil {
		t.Fatal("stale MFA session")
	}
	signIn(t, s)
}

func TestRoleChangeAndRevocation(t *testing.T) {
	s, _ := testService(t)
	admin, _ := signIn(t, s)
	if err := s.Edit(admin, ip, admin.Profile.ID, 1, nil); !errors.Is(err, ErrSelf) {
		t.Fatal(err)
	}
	if err := s.db.Update(func(tx *store.Tx) error { return tx.Put(store.Hosts, "one", 1) }); err != nil {
		t.Fatal(err)
	}
	user, err := s.Create(admin, ip, "ops", testPassword, Access{Role: Operator, Hosts: []string{"one"}})
	if err != nil {
		t.Fatal(err)
	}
	if !user.CanOperate("one") || user.CanSee("other") {
		t.Fatal("scope")
	}
	ops, _, err := s.Login("ops", testPassword, "", ip, "")
	if err != nil || !ops.Profile.MustChange {
		t.Fatal(err)
	}
	if err := s.Revoke(ops, admin.ID, ip); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if _, err := s.Accounts(ops); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if err := s.ChangePassword(ops, ip, testPassword, testPassword+"X"); err != nil {
		t.Fatal(err)
	}
	if ops.Context.Err() == nil {
		t.Fatal("change did not cancel old session")
	}
	ops, _, err = s.Login("ops", testPassword+"X", "", ip, "")
	if err != nil || ops.Profile.MustChange {
		t.Fatal(err)
	}
	if err := s.Edit(ops, ip, admin.Profile.ID, 1, nil); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	viewer := AccessChange{Access: Access{Role: Viewer, AllHosts: true}}
	if !viewer.CanSee("one") || viewer.CanOperate("one") {
		t.Fatal("viewer scope")
	}
	if err := s.Edit(admin, ip, user.ID, user.Revision, &viewer); !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
	if err := s.Edit(admin, ip, user.ID, ops.Profile.Revision, &viewer); err != nil {
		t.Fatal(err)
	}
	if ops.Context.Err() == nil {
		t.Fatal("permission downgrade did not cancel session")
	}
}

func TestLimitsAndValidation(t *testing.T) {
	for _, pw := range []string{"", "short", "          a                       ", "xxxxxxxxxxxxxxxxxxxxxx", "a long passphrase with a\nnewline", strings.Repeat("x", 513)} {
		if validPassword(pw) {
			t.Error("accepted weak/invalid password")
		}
	}
	if !validPassword("平台运维使用的长口令可以包含中文和其他字符。") {
		t.Fatal("unicode")
	}
	l := limiter{keys: map[string]attempt{}}
	now := time.Now()
	for range 10 {
		if !l.allow(now, "key", 10) {
			t.Fatal("rate limit too early")
		}
	}
	if l.allow(now, "key", 10) || !l.allow(now.Add(5*time.Minute), "key", 10) {
		t.Fatal("rate limit")
	}
}
