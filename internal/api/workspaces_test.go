package api

import (
	"bytes"
	"encoding/json"
	"testing"

	"portal/internal/identity"
	"portal/internal/sshtest"
	"portal/internal/store"
)

func TestPrivateTerminalWorkspaces(t *testing.T) {
	c := fixture(t)
	c.login("admin", loginPassword)
	a := c.addNamedHost("app", sshtest.New(t, fixtureCommand))
	b := c.addNamedHost("db", sshtest.New(t, fixtureCommand))
	panel := func(host string) identity.Panel {
		return identity.Panel{Size: 50, Tabs: []identity.TabRef{{Host: host, Revision: 1}}}
	}
	layout := identity.Layout{Name: "routine", Root: &identity.Panel{
		Axis: "horizontal", Children: []identity.Panel{panel(a.ID), panel(b.ID)},
	}}
	result := c.call("POST", "workspaces", layout, 200)
	var saved identity.Workspace
	if err := json.Unmarshal(result, &saved); err != nil || saved.ID == "" || saved.Root == nil || saved.Root.Children[1].Tabs[0].Host != b.ID {
		t.Fatal(err)
	}
	if bytes.Contains(result, []byte(b.Fingerprint)) || bytes.Contains(result, []byte(b.Address)) || bytes.Contains(result, []byte(b.Name)) {
		t.Fatal("endpoint leaked into layout")
	}
	c.call("POST", "workspaces", layout, 409)
	bad := map[string]any{"name": "injected", "root": layout.Root, "command": "never accepted"}
	c.call("POST", "workspaces", bad, 400)
	for _, p := range []identity.Panel{
		{}, {Axis: "horizontal", Children: []identity.Panel{panel(a.ID)}},
		{Axis: "vertical", Children: []identity.Panel{panel(a.ID), panel(b.ID)}, Tabs: panel(b.ID).Tabs},
		{Tabs: panel(a.ID).Tabs, Selected: 1}, {Size: 101, Tabs: panel(a.ID).Tabs},
		{Axis: "vertical", Children: []identity.Panel{panel(a.ID), panel(a.ID), panel(a.ID), panel(a.ID), panel(a.ID)}},
	} {
		c.call("POST", "workspaces", identity.Layout{Name: "bad", Root: &p}, 400)
	}
	var member identity.Profile
	if err := json.Unmarshal(c.call("POST", "members", map[string]any{"name": "limited", "role": "operator", "password": loginPassword, "hosts": []string{a.ID}}, 200), &member); err != nil {
		t.Fatal(err)
	}
	op := *c
	op.cookie = nil
	op.login("limited", loginPassword)
	op.call("PUT", "password", map[string]string{"oldPassword": loginPassword, "newPassword": loginPassword + "!"}, 204)
	who := op.login("limited", loginPassword+"!")
	if string(op.call("GET", "workspaces", nil, 200)) != "[]" {
		t.Fatal("cross-account disclosure")
	}
	op.call("DELETE", "workspaces/"+saved.ID, nil, 404)
	op.call("POST", "workspaces", layout, 403)
	solo := panel(a.ID)
	op.call("POST", "workspaces", identity.Layout{Name: "private", Root: &solo}, 200)
	c.call("DELETE", "members/"+member.ID, map[string]any{"revision": who.Profile.Revision}, 204)
	if err := c.server.cfg.DB.View(func(tx *store.Tx) error {
		if tx.Has(store.Settings, "terminal-layouts.v1."+member.ID) {
			t.Fatal("account preferences left behind")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	c.call("DELETE", "hosts/"+b.ID, map[string]int{"revision": 1}, 204)
	list := c.call("GET", "workspaces", nil, 200)
	if bytes.Contains(list, []byte(b.ID)) || !bytes.Contains(list, []byte(`"root":null`)) {
		t.Fatal("unexpected stale layout", string(list))
	}
	c.call("DELETE", "workspaces/"+saved.ID, nil, 204)
	c.call("DELETE", "workspaces/"+saved.ID, nil, 404)
}
