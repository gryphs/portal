package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"
	"portal/internal/identity"
	"portal/internal/sshtest"
)

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	until := time.Now().Add(2 * time.Second)
	for !condition() {
		if time.Now().After(until) {
			t.Fatal("condition timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type protectedFixture struct {
	*testClient
	base string
	user identity.Session
	msg  resumeInput
	node *sshtest.Server
	ctx  context.Context
}

func (f *protectedFixture) ticket(path string, input any) string {
	f.t.Helper()
	b := f.call("POST", f.base+"/terminal/"+path, input, 200)
	var v struct{ Ticket string }
	if err := json.Unmarshal(b, &v); err != nil || v.Ticket == "" {
		f.t.Fatal("ticket unavailable")
	}
	return v.Ticket
}

func (f *protectedFixture) ready(ws *websocket.Conn, resume bool) {
	f.t.Helper()
	kind, data, err := ws.Read(f.ctx)
	if err != nil || kind != websocket.MessageText {
		f.t.Fatal("missing initial control", err)
	}
	var v struct {
		Type, ID, Secret string
		Resumed          bool
	}
	if json.Unmarshal(data, &v) != nil || v.Type != "ready" || v.Resumed != resume {
		f.t.Fatal("invalid ready message")
	}
	if resume {
		if v.ID != f.msg.ID || v.Secret != "" {
			f.t.Fatal("changed session or disclosed secret")
		}
	} else {
		if len(v.Secret) < 40 || v.ID == "" {
			f.t.Fatal("missing recovery secret")
		}
		f.msg = resumeInput{ID: v.ID, Secret: v.Secret, Revision: 1}
	}
}
func (f *protectedFixture) receive(ws *websocket.Conn, expect string) {
	f.t.Helper()
	var seen []byte
	for len(seen) < len(expect) {
		kind, data, err := ws.Read(f.ctx)
		if err != nil || kind != websocket.MessageBinary {
			f.t.Fatal("missing output", err)
		}
		seen = append(seen, data...)
	}
	if string(seen) != expect {
		f.t.Fatal("duplicate, skipped, or out-of-order PTY bytes")
	}
	f.msg.Received += uint64(len(seen))
}
func (f *protectedFixture) detach(ws *websocket.Conn) {
	f.t.Helper()
	ws.CloseNow()
	waitFor(f.t, func() bool {
		entries := f.server.terminals.list(f.user)
		return len(entries) == 1 && entries[0].DetachedUntil != nil
	})
	if f.node.Shells.Load() != 1 {
		f.t.Fatal("original PTY not retained")
	}
}
func protectedTest(t *testing.T) (*protectedFixture, *websocket.Conn) {
	t.Helper()
	c := fixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	t.Cleanup(cancel)
	user := c.login("admin", loginPassword)
	node := sshtest.New(t, fixtureCommand)
	h := c.addHost(node)
	f := &protectedFixture{testClient: c, base: "hosts/" + h.ID, ctx: ctx, user: user, node: node}
	token := f.ticket("ticket", map[string]any{"cols": 100, "rows": 24, "revision": 1, "flow": true, "resume": true})
	ws := c.ws(ctx, f.base, token, testURL, 101)
	t.Cleanup(func() { ws.CloseNow() })
	f.ready(ws, false)
	f.receive(ws, "fixture$ ")
	return f, ws
}

func TestResumePreservesOnePTY(t *testing.T) {
	f, ws := protectedTest(t)
	path := f.base + "/terminal/resume"
	f.call("POST", path, f.msg, 409)
	initialAuth := f.node.AuthRequests.Load()
	if err := ws.Write(f.ctx, websocket.MessageBinary, []byte("一段输出")); err != nil {
		t.Fatal(err)
	}
	f.receive(ws, "一段输出")
	f.detach(ws)
	bad := f.msg
	bad.Secret = "incorrect"
	f.call("POST", path, bad, 410)
	bad = f.msg
	bad.Received++
	f.call("POST", path, bad, 410)
	// Even the same user in a different authenticated browser cannot attach.
	other := *f.testClient
	other.cookie = nil
	other.login("admin", loginPassword)
	other.call("POST", path, f.msg, 410)
	other.call("DELETE", path, f.msg, 410)
	// The registry and audit can be inspected without disclosing recovery tokens.
	for _, endpoint := range []string{"terminals", "audit"} {
		if data := f.call("GET", endpoint, nil, 200); bytes.Contains(data, []byte(f.msg.Secret)) {
			t.Fatal("recovery token disclosed")
		}
	}
	for range 2 {
		grant := f.ticket("resume", f.msg)
		stale := f.ticket("resume", f.msg)
		next := f.ws(f.ctx, f.base, grant, testURL, 101)
		f.ready(next, true)
		f.ws(f.ctx, f.base, grant, testURL, 403)
		f.ws(f.ctx, f.base, stale, testURL, 410)
		if err := next.Write(f.ctx, websocket.MessageText, fmt.Appendf(nil, `{"type":"ack","bytes":%d}`, f.msg.Received)); err != nil {
			t.Fatal(err)
		}
		if err := next.Write(f.ctx, websocket.MessageBinary, []byte("next")); err != nil {
			t.Fatal(err)
		}
		f.receive(next, "next")
		if f.node.AuthRequests.Load() != initialAuth {
			t.Fatal("reconnected the SSH transport")
		}
		f.detach(next)
	}
	f.call("DELETE", path, f.msg, 204)
	waitFor(t, func() bool { return f.node.Shells.Load() == 0 && len(f.server.terminals.list(f.user)) == 0 })
	f.call("POST", path, f.msg, 410)
}

func TestProtectedRevocationAndExplicitClose(t *testing.T) {
	for _, mode := range []string{"logout", "normal-close", "invalid-ack", "host-delete", "operator-disconnect"} {
		t.Run(mode, func(t *testing.T) {
			f, ws := protectedTest(t)
			switch mode {
			case "logout":
				f.detach(ws)
				f.call("POST", "logout", nil, 204)
			case "normal-close":
				ws.Close(websocket.StatusNormalClosure, "")
			case "invalid-ack":
				ws.Write(f.ctx, websocket.MessageText, []byte(`{"type":"ack","bytes":100000}`))
			case "host-delete":
				f.detach(ws)
				f.call("DELETE", f.base, map[string]int{"revision": 1}, 204)
			case "operator-disconnect":
				f.detach(ws)
				f.call("DELETE", "terminals/"+f.msg.ID, nil, 204)
			}
			waitFor(t, func() bool { return f.node.Shells.Load() == 0 && len(f.server.terminals.list(f.user)) == 0 })
		})
	}
}

func TestResumeGraceAndStaleExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first := make(chan struct{})
		p := &protectedPTY{ctx: ctx, cancel: cancel, record: &activeTerminal{}, wire: first, epoch: 1, stream: &streamOutput{ctx: ctx}}
		p.release(first, true)
		time.Sleep(resumeGrace - time.Second)
		second, err := p.claim(1, 0)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if ctx.Err() != nil {
			t.Fatal("obsolete timer canceled a resumed shell")
		}
		p.release(second, true)
		time.Sleep(resumeGrace - time.Second)
		third, err := p.claim(2, 0)
		if err != nil {
			t.Fatal(err)
		}
		// A handshake that did not reach ready must not extend protection.
		p.release(third, false)
		time.Sleep(time.Second)
		synctest.Wait()
		if ctx.Err() == nil {
			t.Fatal("detached terminal not expired")
		}
		if _, err := p.claim(3, 0); err == nil {
			t.Fatal("revived expired terminal")
		}
	})
}

func TestTerminalProtocolDoesNotRenewIdleLogin(t *testing.T) {
	f, ws := protectedTest(t)
	peek := func() time.Time {
		var s identity.Session
		if err := json.Unmarshal(f.call("GET", "session", nil, 200), &s); err != nil {
			t.Fatal(err)
		}
		return s.LastActive
	}
	before := peek()
	// Device status replies are generated without anyone using the keyboard.
	const reply = "\x1b[7;12R"
	if err := ws.Write(f.ctx, websocket.MessageBinary, []byte(reply)); err != nil {
		t.Fatal(err)
	}
	f.receive(ws, reply)
	if !peek().Equal(before) {
		t.Fatal("automatic PTY traffic renewed platform access")
	}
	f.call("POST", "session/touch", nil, 200)
	if !peek().After(before) {
		t.Fatal("explicit activity failed to renew access")
	}
}
