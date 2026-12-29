package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"portal/internal/identity"
	"portal/internal/inventory"
	"portal/internal/remote"
	"portal/internal/sshtest"
)

func TestTerminalRegistryCapacity(t *testing.T) {
	var r terminalRegistry
	admin := identity.Session{Device: identity.Device{ID: "browser"}, Profile: identity.Profile{ID: "account", Access: identity.Access{Role: identity.Admin, AllHosts: true}}}
	target := inventory.Host{ID: "first"}
	hold := func() (*activeTerminal, error) {
		return r.reserve(admin, target, "127.0.0.1", dimensions{80, 24}, func() {})
	}
	for range maxTerminalsPerHost {
		if _, err := hold(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := hold(); !errors.Is(err, remote.ErrBusy) {
		t.Fatal(err)
	}
	all := r.list(admin)
	for _, i := range all {
		r.release(i.ID)
	}
	if !r.available(admin, target.ID) {
		t.Fatal("slots not released")
	}
	for i := range maxTerminalsPerSession {
		target.ID = string(rune('a' + i))
		if _, err := hold(); err != nil {
			t.Fatal(err)
		}
	}
	target.ID = "another"
	if _, err := hold(); !errors.Is(err, remote.ErrBusy) {
		t.Fatal("no session limit", err)
	}
}

func TestAdminCanEndOnePTYWithoutLoggingOutTheOperator(t *testing.T) {
	a := fixture(t)
	a.login("admin", loginPassword)
	h := a.addHost(sshtest.New(t, fixtureCommand))
	create := func(name string) *testClient {
		a.call("POST", "members", map[string]any{"name": name, "role": "operator", "password": loginPassword, "hosts": []string{h.ID}}, 200)
		c := *a
		c.cookie = nil
		c.login(name, loginPassword)
		c.call("PUT", "password", map[string]string{"oldPassword": loginPassword, "newPassword": loginPassword + "!"}, 204)
		c.login(name, loginPassword+"!")
		return &c
	}
	operator, peer := create("operator-one"), create("operator-two")
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	base := "hosts/" + h.ID
	var grant struct{ Ticket string }
	if err := json.Unmarshal(operator.call("POST", base+"/terminal/ticket", map[string]int{"revision": 1, "cols": 84, "rows": 24}, 200), &grant); err != nil {
		t.Fatal(err)
	}
	ws := operator.ws(ctx, base, grant.Ticket, testURL, 101)
	defer ws.CloseNow()
	for {
		kind, b, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if kind == websocket.MessageText && bytes.Contains(b, []byte("ready")) {
			break
		}
	}
	mine := operator.call("GET", "terminals", nil, 200)
	if !bytes.Contains(mine, []byte(`"current":true`)) {
		t.Fatal(string(mine))
	}
	var all []terminalInfo
	if err := json.Unmarshal(a.call("GET", "terminals", nil, 200), &all); err != nil || len(all) != 1 || all[0].Current || !all[0].Connected || all[0].Cols != 84 {
		t.Fatal(err, all)
	}
	if got := peer.call("GET", "terminals", nil, 200); strings.TrimSpace(string(got)) != "[]" {
		t.Fatal("peer session visible")
	}
	url := "terminals/" + all[0].ID
	peer.call("DELETE", url, nil, 404)
	a.call("DELETE", url, nil, 204)
	for {
		if _, _, err := ws.Read(ctx); err != nil {
			break
		}
	}
	if ctx.Err() != nil {
		t.Fatal("PTY did not end")
	}
	operator.call("GET", "hosts", nil, 200)
	if out := a.call("GET", "audit", nil, 200); !bytes.Contains(out, []byte("terminal.disconnect")) {
		t.Fatal("no disconnect audit")
	}
}
