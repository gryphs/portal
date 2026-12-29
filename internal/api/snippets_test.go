package api

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"portal/internal/identity"
	"portal/internal/store"
)

func TestPrivateCommandLibrary(t *testing.T) {
	c := fixture(t)
	c.login("admin", loginPassword)
	const path = "snippets"
	private := identity.SnippetDraft{Name: "电脑甲", Group: "可靠性管理", Text: "printf '%s' COMMAND_FIXTURE_123 "}
	var entry identity.Snippet
	if err := json.Unmarshal(c.call("POST", path, private, 200), &entry); err != nil || entry.Revision != 1 || entry.Text != private.Text || entry.ID == "" {
		t.Fatal(err)
	}
	c.call("POST", path, private, 409)
	for _, cmd := range []string{" ", "exit\n", "ls\t", "a\u202eb", "exit\r", "a\033b", "a\u200bb", "a\u2028b", strings.Repeat("测", 1025)} {
		c.call("POST", path, identity.SnippetDraft{Name: "abc", Text: cmd}, 400)
	}
	c.call("POST", path, map[string]any{"name": "bad", "text": "pwd", "host": "node"}, 400)

	url := path + "/" + entry.ID
	next := entry.SnippetDraft
	next.Text = "pwd"
	c.call("PUT", url, next, 200)
	c.call("PUT", url, next, 409)
	c.call("DELETE", url, map[string]any{"revision": 1}, 409)
	list := c.call("GET", path, nil, 200)
	if !bytes.Contains(list, []byte(`"revision":2`)) || bytes.Contains(list, []byte("COMMAND_FIXTURE_123")) {
		t.Fatal("stale record")
	}

	for _, role := range []string{"viewer", "operator"} {
		var profile identity.Profile
		if err := json.Unmarshal(c.call("POST", "members", map[string]string{"name": role, "role": role, "password": loginPassword}, 200), &profile); err != nil {
			t.Fatal(err)
		}
		op := *c
		op.cookie = nil
		op.login(role, loginPassword)
		op.call("GET", path, nil, 403)
		op.call("PUT", "password", map[string]string{"oldPassword": loginPassword, "newPassword": loginPassword + "!"}, 204)
		who := op.login(role, loginPassword+"!")
		if role == "viewer" {
			op.call("GET", path, nil, 403)
			op.call("POST", path, private, 403)
			op.call("PUT", url, next, 403)
			op.call("DELETE", url, map[string]any{"revision": 2}, 403)
		} else {
			if string(op.call("GET", path, nil, 200)) != "[]" {
				t.Fatal("read another user")
			}
			op.call("POST", path, private, 200)
			op.call("PUT", url, next, 404)
			op.call("DELETE", url, map[string]any{"revision": 2}, 404)
		}
		c.call("DELETE", "members/"+profile.ID, map[string]any{"revision": who.Profile.Revision}, 204)
		if err := c.server.cfg.DB.View(func(tx *store.Tx) error {
			if tx.Has(store.Settings, "terminal-snippets.v1."+profile.ID) {
				t.Fatal("private commands left behind")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	c.call("DELETE", url, map[string]any{"revision": 2}, 204)
	if string(c.call("GET", path, nil, 200)) != "[]" {
		t.Fatal("not deleted")
	}
	audit := c.call("GET", "audit", nil, 200)
	if !bytes.Contains(audit, []byte("snippet.create")) {
		t.Fatal("no command change event")
	}
	for _, key := range []string{private.Name, private.Group, "COMMAND_FIXTURE_123"} {
		if bytes.Contains(audit, []byte(key)) {
			t.Fatal("command or name in audit")
		}
	}
}
