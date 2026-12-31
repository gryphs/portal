package api

import (
	"bytes"
	"strings"
	"time"

	"github.com/coder/websocket"
)

const diagnosticProtocol = "portal.health.v1"

func (s *Server) diagnosticRoutes() {
	s.route("GET /api/diagnostics/ws", signedIn, false, 10*time.Second, s.diagnosticSocket)
}

// Exercise the same-origin browser path without creating a PTY, doing SSH,
// relaying arbitrary messages or returning platform-specific information.
func (s *Server) diagnosticSocket(q *request) (any, error) {
	values := q.r.Header.Values("Sec-WebSocket-Protocol")
	if len(values) != 1 || q.r.URL.RawQuery != "" || q.r.Header.Get("Origin") == "" {
		return nil, errInput
	}
	fields := strings.Split(values[0], ",")
	if len(fields) != 2 || strings.TrimSpace(fields[0]) != diagnosticProtocol || strings.TrimSpace(fields[1]) != "page."+q.session.ID {
		return nil, errInput
	}
	return nil, s.exclusive("diag:"+q.session.Profile.ID, func() error {
		q.sent = true
		ws, err := websocket.Accept(q.w, q.r, &websocket.AcceptOptions{Subprotocols: []string{diagnosticProtocol}})
		if err != nil {
			return nil
		}
		defer ws.CloseNow()
		ws.SetReadLimit(8)
		for n := byte(1); n <= 3; n++ {
			kind, b, err := ws.Read(q.ctx())
			if err != nil || kind != websocket.MessageBinary || !bytes.Equal(b, []byte{0x50, n}) {
				return nil
			}
			if ws.Write(q.ctx(), websocket.MessageBinary, []byte{0x51, n}) != nil {
				return nil
			}
		}
		// The client closes after receiving the third reply. The route deadline
		// also bounds a client that never acknowledges completion.
		_, _, _ = ws.Read(q.ctx())
		return nil
	})
}
