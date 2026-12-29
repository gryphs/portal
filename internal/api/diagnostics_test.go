package api

import (
	"bytes"
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestWebSocketDiagnostics(t *testing.T) {
	c := fixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	dial := func(origin, id, raw string, want int) *websocket.Conn {
		t.Helper()
		h := http.Header{}
		if origin != "" {
			h.Set("Origin", origin)
		}
		if c.cookie != nil {
			h.Set("Cookie", c.cookie.Name+"="+c.cookie.Value)
		}
		ws, r, err := websocket.Dial(ctx, "wss://127.0.0.1:11888/api/diagnostics/ws"+raw, &websocket.DialOptions{
			HTTPClient: c.http, HTTPHeader: h, Subprotocols: []string{diagnosticProtocol, "page." + id},
		})
		if r == nil || r.StatusCode != want || want == 101 && err != nil {
			t.Fatalf("expected %d, received %v (%v)", want, r, err)
		}
		return ws
	}
	dial(testURL, "x", "", 401)
	auth := c.login("admin", loginPassword)
	dial("", auth.ID, "", 403)
	dial("https://other.invalid", auth.ID, "", 403)
	dial(testURL, "other", "", 400)
	dial(testURL, auth.ID, "?token=wrong", 400)
	ws := dial(testURL, auth.ID, "", 101)
	defer ws.CloseNow()
	if ws.Subprotocol() != diagnosticProtocol {
		t.Fatal("diagnostics subprotocol")
	}
	dial(testURL, auth.ID, "", 429)
	for i := byte(1); i <= 3; i++ {
		if err := ws.Write(ctx, websocket.MessageBinary, []byte{0x50, i}); err != nil {
			t.Fatal(err)
		}
		typ, data, err := ws.Read(ctx)
		if err != nil || typ != websocket.MessageBinary || !bytes.Equal(data, []byte{0x51, i}) {
			t.Fatalf("unexpected probe %x %v", data, err)
		}
	}
	if err := ws.Close(websocket.StatusNormalClosure, ""); err != nil {
		t.Fatal(err)
	}
}

func TestWebSocketDiagnosticsRejectsInput(t *testing.T) {
	c := fixture(t)
	a := c.login("admin", loginPassword)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "wss://127.0.0.1:11888/api/diagnostics/ws", &websocket.DialOptions{HTTPClient: c.http,
		HTTPHeader:   http.Header{"Origin": []string{testURL}, "Cookie": []string{c.cookie.Name + "=" + c.cookie.Value}},
		Subprotocols: []string{diagnosticProtocol, "page." + a.ID}})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	if err = ws.Write(ctx, websocket.MessageBinary, []byte("input")); err != nil {
		t.Fatal(err)
	}
	if _, _, err = ws.Read(ctx); err == nil || ctx.Err() != nil {
		t.Fatalf("malformed frame not terminated: %v", err)
	}
}
