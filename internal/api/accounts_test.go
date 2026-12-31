package api

import (
	"encoding/json"
	"testing"

	"portal/internal/identity"
)

func TestRenameAccountAPI(t *testing.T) {
	c := fixture(t)
	admin := c.login("admin", loginPassword)
	member := c.call("POST", "members", map[string]any{"name": "reviewer", "password": loginPassword, "role": "viewer"}, 200)
	var profile identity.Profile
	if err := json.Unmarshal(member, &profile); err != nil {
		t.Fatal(err)
	}
	viewer := *c
	viewer.cookie = nil
	viewer.login("reviewer", loginPassword)
	viewer.call("PUT", "account/name", map[string]any{"name": "auditor", "revision": profile.Revision}, 403)
	newPassword := loginPassword + " for the viewer"
	viewer.call("PUT", "password", map[string]string{"oldPassword": loginPassword, "newPassword": newPassword}, 204)
	session := viewer.login("reviewer", newPassword)
	viewer.call("PUT", "members/"+admin.Profile.ID+"/name", map[string]any{"name": "auditor", "revision": admin.Profile.Revision}, 403)

	path := "members/" + profile.ID + "/name"
	for _, test := range []struct {
		name     string
		revision uint64
		status   int
		code     string
	}{
		{"4invalid", session.Profile.Revision, 400, "account_name"},
		{"  Reviewer  ", session.Profile.Revision, 400, "account_name_unchanged"},
		{"  ADMIN  ", session.Profile.Revision, 409, "account_name_taken"},
		{"auditor", profile.Revision, 409, "conflict"},
	} {
		body := c.call("PUT", path, map[string]any{"name": test.name, "revision": test.revision}, test.status)
		var issue problem
		if err := json.Unmarshal(body, &issue); err != nil || issue.Code != test.code {
			t.Fatalf("expected %s, got %s (%v)", test.code, body, err)
		}
	}
	viewer.call("GET", "session", nil, 200)
	c.call("PUT", path, map[string]any{"name": "auditor", "revision": session.Profile.Revision}, 204)
	c.call("GET", "session", nil, 200)
	viewer.call("GET", "session", nil, 401)
	viewer.call("POST", "login", map[string]string{"name": "reviewer", "password": newPassword}, 401)
	renamed := viewer.login("auditor", newPassword)
	if renamed.Profile.ID != profile.ID || renamed.Profile.Role != identity.Viewer || renamed.Profile.Revision != session.Profile.Revision+1 {
		t.Fatal("mismatched member identity after rename")
	}

	input := map[string]any{"name": "audit-reader", "revision": renamed.Profile.Revision}
	viewer.csrf = ""
	viewer.call("PUT", "account/name", input, 403)
	viewer.csrf = renamed.CSRF
	viewer.call("PUT", "account/name", input, 204)
	if viewer.cookie.MaxAge >= 0 || viewer.cookie.Value != "" {
		t.Fatal("self rename did not clear the session cookie")
	}
	viewer.call("GET", "session", nil, 401)
	if self := viewer.login("audit-reader", newPassword); self.Profile.ID != profile.ID {
		t.Fatal("mismatched self-service identity after rename")
	}
}
