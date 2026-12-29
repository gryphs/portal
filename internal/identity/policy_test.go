package identity

import (
	"errors"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"portal/internal/store"
)

func TestPolicyChangesSessionAuthority(t *testing.T) {
	s, now := testService(t)
	admin, _ := signIn(t, s)
	_, err := s.SetPolicy(admin, ip, testPassword, "", Policy{RequireMFA: Administrators})
	if !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	for name, role := range map[string]Role{"ops": Operator, "viewer": Viewer} {
		if _, err := s.Create(admin, ip, name, testPassword, Access{Role: role, AllHosts: true}); err != nil {
			t.Fatal(err)
		}
	}
	ops, _, err := s.Login("ops", testPassword, "", ip, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ChangePassword(ops, ip, testPassword, testPassword+"-ops"); err != nil {
		t.Fatal(err)
	}
	ops, _, err = s.Login("ops", testPassword+"-ops", "", ip, "")
	if err != nil {
		t.Fatal(err)
	}
	viewer, _, err := s.Login("viewer", testPassword, "", ip, "")
	if err != nil {
		t.Fatal(err)
	}
	secret, err := s.BeginMFA(admin, ip, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	otp := func() string {
		code, err := totp.GenerateCode(secret.Secret, *now)
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	codes, err := s.FinishMFA(admin, ip, otp())
	if err != nil {
		t.Fatal(err)
	}
	admin, token, err := s.Login("admin", testPassword, codes[0], ip, "")
	if err != nil {
		t.Fatal(err)
	}
	initial, err := s.Policy(admin)
	if err != nil || initial.RequireMFA != Optional || initial.Revision != 0 {
		t.Fatal(initial, err)
	}
	next := Policy{RequireMFA: Privileged}
	if _, err := s.SetPolicy(admin, ip, testPassword, codes[1], next); !errors.Is(err, ErrAuthenticator) {
		t.Fatal(err)
	}
	*now = now.Add(time.Minute)
	result, err := s.SetPolicy(admin, ip, testPassword, otp(), next)
	if err != nil || result.Revision != 1 {
		t.Fatal(err)
	}
	if ops.Context.Err() == nil || viewer.Context.Err() != nil {
		t.Fatal("incorrect sessions revoked")
	}
	admin, err = s.Lookup(token)
	if err != nil || !admin.Profile.MFARequired || admin.Profile.NeedsMFA() {
		t.Fatal(err)
	}
	if err := s.DisableMFA(admin, ip, testPassword, codes[1]); !errors.Is(err, ErrMFAPolicy) {
		t.Fatal(err)
	}
	if _, err := s.SetPolicy(admin, ip, testPassword, otp(), Policy{RequireMFA: Optional, Revision: 1}); !errors.Is(err, ErrAuthenticator) {
		t.Fatal(err)
	}
	ops, _, err = s.Login("ops", testPassword+"-ops", "", ip, "")
	if err != nil || !ops.Profile.NeedsMFA() {
		t.Fatal(err)
	}
	if _, err := s.Workspaces(ops); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	*now = now.Add(time.Minute)
	if _, err := s.SetPolicy(admin, ip, testPassword, otp(), Policy{RequireMFA: Optional}); !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
	if _, err := s.SetPolicy(admin, ip, testPassword, otp(), Policy{RequireMFA: Optional, Revision: 1}); err != nil {
		t.Fatal(err)
	}
	if ops.Context.Err() == nil {
		t.Fatal("restricted session silently upgraded")
	}
	if status, err := s.Factors(admin); err != nil || status.Required || status.Remaining != 7 {
		t.Fatal(err, status)
	}
}

func TestReplaceRecoveryRequiresCurrentAuthenticator(t *testing.T) {
	s, now := testService(t)
	admin, _ := signIn(t, s)
	begin, err := s.BeginMFA(admin, ip, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.GenerateCode(begin.Secret, *now)
	old, err := s.FinishMFA(admin, ip, code)
	if err != nil {
		t.Fatal(err)
	}
	admin, _, err = s.Login("admin", testPassword, old[0], ip, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{old[1], code, ""} {
		if _, err := s.ReplaceRecovery(admin, ip, testPassword, invalid); !errors.Is(err, ErrAuthenticator) {
			t.Fatal(err)
		}
	}
	*now = now.Add(time.Minute)
	next, _ := totp.GenerateCode(begin.Secret, *now)
	codes, err := s.ReplaceRecovery(admin, ip, testPassword, next)
	if err != nil || len(codes) != 8 || admin.Context.Err() == nil {
		t.Fatal(err)
	}
	if _, _, err := s.Login("admin", testPassword, old[1], ip, ""); !errors.Is(err, ErrAuth) {
		t.Fatal("old code accepted", err)
	}
	if _, _, err := s.Login("admin", testPassword, codes[0], ip, ""); err != nil {
		t.Fatal(err)
	}
	if validPassword("    aaaaaaaaaaaaaaaaaaaa") || validPassword("某某某某某某某某某某某某某某某 ") {
		t.Fatal("repeated character password accepted")
	}
}
