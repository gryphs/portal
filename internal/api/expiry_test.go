package api

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"portal/internal/identity"
	"portal/internal/sshtest"
)

func TestAccountExpiryClosesLiveAndDetachedPTY(t *testing.T) {
	c := fixture(t)
	c.login("admin", loginPassword)
	node := sshtest.New(t, fixtureCommand)
	h := c.addHost(node)
	c.call("POST", "members", map[string]any{"name": "vendor", "password": loginPassword, "role": "operator", "allHosts": true}, 200)
	client := *c
	client.cookie = nil
	client.login("vendor", loginPassword)
	const password = loginPassword + "-new"
	client.call("PUT", "password", map[string]string{"oldPassword": loginPassword, "newPassword": password}, 204)
	var list []identity.Profile
	if err := json.Unmarshal(c.call("GET", "members", nil, 200), &list); err != nil || len(list) != 2 || list[1].Name != "vendor" {
		t.Fatal("missing user", err)
	}
	until := time.Now().UTC().Add(5 * time.Second)
	c.call("PUT", "members/"+list[1].ID, map[string]any{"revision": list[1].Revision, "role": "operator", "hosts": []string{h.ID}, "expiresAt": until}, 204)
	user := client.login("vendor", password)
	if !user.Deadline().Equal(until) {
		t.Fatal("wrong session deadline")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	f := &protectedFixture{testClient: &client, base: "hosts/" + h.ID, ctx: ctx, user: user, node: node}
	input := map[string]any{"cols": 100, "rows": 24, "revision": 1, "flow": true, "resume": true}
	ws := f.ws(ctx, f.base, f.ticket("ticket", input), testURL, 101)
	defer ws.CloseNow()
	f.ready(ws, false)
	f.receive(ws, "fixture$ ")
	f.detach(ws)
	first := f.msg
	second := f.ws(ctx, f.base, f.ticket("ticket", input), testURL, 101)
	defer second.CloseNow()
	f.ready(second, false)
	f.receive(second, "fixture$ ")
	if node.Shells.Load() != 2 {
		t.Fatal("expected two PTYs")
	}
	data := client.call("POST", "session/touch", nil, 200)
	var touch struct{ Expires, HardLimit time.Time }
	if err := json.Unmarshal(data, &touch); err != nil || !touch.Expires.Equal(until) || !touch.HardLimit.Equal(until) {
		t.Fatal("activity extended access", err)
	}
	// No polling, HTTP requests or sweeps may be required for expiry.
	for {
		if _, _, err := second.Read(ctx); err != nil {
			break
		}
	}
	if ctx.Err() != nil || time.Now().Before(until) {
		t.Fatal("PTY did not end at expiry", ctx.Err())
	}
	waitFor(t, func() bool { return node.Shells.Load() == 0 && len(c.server.terminals.list(user)) == 0 })
	client.call("POST", f.base+"/terminal/resume", first, 401)
	client.call("GET", "session", nil, 401)
	denied := client.call("POST", "login", map[string]string{"name": "vendor", "password": password}, 401)
	if !bytes.Contains(denied, []byte("login_failed")) {
		t.Fatal("expired account disclosed")
	}
}
