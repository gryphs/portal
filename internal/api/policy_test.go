package api

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"portal/internal/identity"
)

func TestForcedEnrollmentCannotReachOperationalRoutes(t *testing.T) {
	c := fixture(t)
	c.login("admin", loginPassword)
	pass := map[string]any{"password": loginPassword}
	enroll := func() (string, []string) {
		t.Helper()
		var enrollment identity.Enrollment
		if err := json.Unmarshal(c.call("POST", "mfa/begin", pass, 200), &enrollment); err != nil {
			t.Fatal(err)
		}
		otp, _ := totp.GenerateCode(enrollment.Secret, time.Now())
		var res struct{ Codes []string }
		if err := json.Unmarshal(c.call("POST", "mfa/confirm", map[string]string{"code": otp}, 200), &res); err != nil || len(res.Codes) != 8 {
			t.Fatal(err)
		}
		return enrollment.Secret, res.Codes
	}
	withMFA := func(code string) {
		t.Helper()
		var session identity.Session
		if err := json.Unmarshal(c.call("POST", "login", map[string]string{"name": "admin", "password": loginPassword, "code": code}, 200), &session); err != nil {
			t.Fatal(err)
		}
		c.csrf = session.CSRF
	}
	secret, codes := enroll()
	withMFA(codes[0])
	otp, _ := totp.GenerateCode(secret, time.Now().Add(30*time.Second))
	c.call("PUT", "policy", map[string]any{"password": loginPassword, "code": otp, "revision": 0, "requireMFA": "all"}, 200)
	c.call("GET", "policy", nil, 200)
	c.call("DELETE", "mfa", map[string]any{"password": loginPassword, "code": codes[1]}, 403)
	c.call("POST", "members", map[string]any{"name": "other", "role": "admin", "password": loginPassword}, 200)
	other := c.login("other", loginPassword)
	if !other.Profile.MustChange || !other.Profile.NeedsMFA() {
		t.Fatal("incomplete account unrestricted")
	}
	c.call("POST", "mfa/begin", pass, 403)
	c.call("PUT", "password", map[string]string{"oldPassword": loginPassword, "newPassword": loginPassword + "2"}, 204)
	other = c.login("other", loginPassword+"2")
	if other.Profile.MustChange || !other.Profile.NeedsMFA() {
		t.Fatal("policy was not enforced")
	}
	for _, path := range []string{"members", "hosts", "metrics", "sessions", "policy", "audit", "system", "terminals"} {
		c.call("GET", path, nil, 403)
	}
	c.call("POST", "hosts/some-id/terminal/ticket", map[string]any{}, 403)
	c.call("GET", "session", nil, 200)
	pass["password"] = loginPassword + "2"
	_, codes = enroll()
	var session identity.Session
	if err := json.Unmarshal(c.call("POST", "login", map[string]string{"name": "other", "password": loginPassword + "2", "code": codes[0]}, 200), &session); err != nil {
		t.Fatal(err)
	}
	if session.Profile.Restricted() {
		t.Fatal("enrolled account blocked")
	}
	c.call("GET", "hosts", nil, 200)
}
