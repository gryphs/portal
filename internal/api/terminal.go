package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"portal/internal/identity"
	"portal/internal/inventory"
	"portal/internal/remote"
	"portal/internal/store"
)

const terminalProtocol = "portal.v1"

type dimensions struct {
	Cols int `json:"cols"`
	Rows int `json:"rows"`
}

func (d dimensions) valid() bool { return remote.ValidTerminalSize(d.Rows, d.Cols) }

type ticket struct {
	session       string
	host          string
	revision      uint64
	size          dimensions
	flow          bool
	protected     bool
	packed        bool
	resumeID      string
	epoch, offset uint64
	expires       time.Time
}

type ticketStore struct {
	mu     sync.Mutex
	values map[[32]byte]ticket
}

func (t *ticketStore) issue(v ticket) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.values == nil {
		t.values = make(map[[32]byte]ticket)
	}
	if len(t.values) >= 512 {
		return "", remote.ErrBusy
	}
	n := 0
	for _, existing := range t.values {
		if existing.session == v.session {
			n++
		}
	}
	if n >= 8 {
		return "", remote.ErrBusy
	}
	token := rand.Text() + rand.Text()
	v.expires = time.Now().Add(25 * time.Second)
	t.values[sha256.Sum256([]byte(token))] = v
	return token, nil
}

func (t *ticketStore) consume(token, session, host string) (ticket, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := sha256.Sum256([]byte(token))
	v, ok := t.values[key]
	if !ok || v.session != session || v.host != host || !time.Now().Before(v.expires) {
		return ticket{}, errTicket
	}
	delete(t.values, key)
	return v, nil
}

func (t *ticketStore) clean() {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	for k, v := range t.values {
		if !now.Before(v.expires) {
			delete(t.values, k)
		}
	}
}

func (s *Server) terminalRoutes() {
	s.route("POST /api/hosts/{host}/terminal/resume", hostOperate, false, short, s.recoverTerminal)
	s.route("DELETE /api/hosts/{host}/terminal/resume", hostOperate, false, short, s.recoverTerminal)
	s.route("GET /api/workspaces", signedIn, false, short, func(q *request) (any, error) {
		return s.auth.Workspaces(q.session)
	})
	s.route("POST /api/workspaces", signedIn, false, short, func(q *request) (any, error) {
		in, err := decode[identity.Layout](q)
		if err != nil {
			return nil, err
		}
		return s.auth.SaveWorkspace(q.session, q.ip, in)
	})
	s.route("DELETE /api/workspaces/{layout}", signedIn, false, short, func(q *request) (any, error) {
		return nil, s.auth.DeleteWorkspace(q.session, q.ip, q.r.PathValue("layout"))
	})
	s.route("POST /api/hosts/{host}/terminal/ticket", hostOperate, true, short, func(q *request) (any, error) {
		in, err := decode[struct {
			dimensions
			Revision uint64 `json:"revision"`
			Flow     bool   `json:"flow"`
			Resume   bool   `json:"resume"`
		}](q)
		if err != nil || !in.valid() || in.Resume && !in.Flow {
			return nil, errInput
		}
		h, err := s.nodes.Host(q.hostID())
		if err != nil {
			return nil, err
		}
		if h.Disabled {
			return nil, inventory.ErrDisabled
		}
		if h.Revision != in.Revision {
			return nil, store.ErrConflict
		}
		if !s.terminals.available(q.session, h.ID) {
			return nil, remote.ErrBusy
		}
		token, err := s.tickets.issue(ticket{session: q.session.ID, host: h.ID, revision: h.Revision, size: in.dimensions, flow: in.Flow, protected: in.Resume})
		if err != nil {
			return nil, err
		}
		return map[string]string{"ticket": token}, nil
	})
	s.route("GET /api/hosts/{host}/terminal", hostOperate, false, 0, s.terminal)
}

func protocolToken(r *http.Request) string {
	if r.URL.RawQuery != "" || r.Method != http.MethodGet || r.Header.Get("Origin") == "" {
		return ""
	}
	fields := strings.Split(r.Header.Get("Sec-WebSocket-Protocol"), ",")
	if len(fields) != 2 || strings.TrimSpace(fields[0]) != terminalProtocol {
		return ""
	}
	token, ok := strings.CutPrefix(strings.TrimSpace(fields[1]), "ticket.")
	if !ok || len(token) > 128 {
		return ""
	}
	return token
}

func (s *Server) terminal(q *request) (any, error) {
	v, err := s.tickets.consume(protocolToken(q.r), q.session.ID, q.hostID())
	if err != nil {
		return nil, err
	}
	h, err := s.nodes.Host(v.host)
	if err != nil {
		return nil, err
	}
	if h.Revision != v.revision {
		return nil, store.ErrConflict
	}
	if h.Disabled {
		return nil, inventory.ErrDisabled
	}
	if v.resumeID != "" {
		return s.resumeTerminal(q, v, h)
	}
	var ctx context.Context
	var cancel context.CancelFunc
	if v.protected {
		ctx, cancel = protectedContext(s, q.session)
	} else {
		ctx, cancel = context.WithCancel(q.ctx())
	}
	defer cancel()
	record, err := s.terminals.reserve(q.session, h, q.ip, v.size, cancel)
	if err != nil {
		return nil, err
	}
	defer s.terminals.release(record.info.ID)
	target := h.Name + " · " + record.info.Target + " · " + record.info.ID
	if err := s.cfg.DB.Audit(q.actor(), "terminal.open", target, "started"); err != nil {
		return nil, err
	}
	q.sent = true
	ws, err := websocket.Accept(q.w, q.r, &websocket.AcceptOptions{Subprotocols: []string{terminalProtocol}})
	if err != nil {
		s.cfg.DB.Audit(q.actor(), "terminal.open", target, "failed")
		return nil, nil
	}
	defer ws.CloseNow()
	ws.SetReadLimit(32 << 10)
	wire := s.terminalWire(q, ws)
	opened := false
	err = s.nodes.Terminal(ctx, h.ID, v.revision, func(live context.Context, shell *remote.Terminal) error {
		var output io.Writer
		var stream *streamOutput
		var ack func(int) bool
		if v.protected {
			stream = &streamOutput{ctx: live}
			output = stream
		} else {
			direct := &terminalOutput{ctx: live, wire: wire, cancel: cancel}
			if v.flow {
				direct.window = &outputWindow{flight: flight{wire: wire}}
				ack = direct.window.acknowledge
			}
			output = direct
		}
		stdin, err := shell.Start(v.size.Rows, v.size.Cols, output)
		if err != nil {
			return err
		}
		if err := s.cfg.DB.Audit(q.actor(), "terminal.open", target, "ok"); err != nil {
			return err
		}
		opened = true
		record.online.Store(true)
		if stream != nil {
			return s.runProtected(live, cancel, wire, record, shell, stdin, stream, v.revision)
		}
		msg := map[string]any{"type": "ready", "id": record.info.ID}
		if v.flow {
			msg["codec"] = outputCodec
			msg["heartbeat"] = true
		}
		if err := wire.control(live, msg); err != nil {
			return err
		}
		go func() {
			defer cancel()
			s.readTerminal(live, wire, shell, stdin, record, ack)
		}()
		go wire.keep(live, cancel, record)
		exit := shell.Wait()
		if live.Err() != nil {
			return live.Err()
		}
		wire.control(live, map[string]any{"type": "exit", "code": exit})
		return nil
	})
	if !opened {
		s.cfg.DB.Audit(q.actor(), "terminal.open", target, "failed")
		if err != nil && ctx.Err() == nil {
			p := describe(err)
			wire.control(ctx, map[string]string{"type": "error", "code": p.Code, "message": p.Message})
		}
	} else {
		s.cfg.DB.Audit(q.actor(), "terminal.close", target, "ok")
	}
	return nil, nil
}

type terminalOutput struct {
	window *outputWindow
	ctx    context.Context
	wire   *terminalWire
	cancel context.CancelFunc
}

func (out *terminalOutput) Write(b []byte) (int, error) {
	written := 0
	for len(b) != 0 {
		n := min(len(b), terminalFrame)
		if out.window != nil {
			if err := out.window.reserve(out.ctx, n); err != nil {
				return written, err
			}
		}
		if err := out.wire.write(out.ctx, b[:n]); err != nil {
			out.cancel()
			return written, err
		}
		written += n
		b = b[n:]
	}
	return written, nil
}

// Binary frames contain PTY bytes. Text frames are resize or flow control,
// never shell commands. PTY bytes include automatic responses generated by
// the terminal emulator, so only the separate browser activity endpoint can
// extend the idle deadline.
func (s *Server) readTerminal(ctx context.Context, wire *terminalWire, shell *remote.Terminal, stdin io.Writer, record *activeTerminal, ack func(int) bool) bool {
	start := time.Now()
	frames, n := 0, 0
	for {
		kind, b, err := wire.ws.Read(ctx)
		if err != nil {
			status := websocket.CloseStatus(err)
			if status == statusReattach && record.protected.Load() != nil {
				return false
			}
			return status != -1 && status != websocket.StatusAbnormalClosure
		}
		now := time.Now()
		if now.Sub(start) >= time.Second {
			start = now
			frames = 0
			n = 0
		}
		frames++
		n += len(b)
		if frames > 300 || n > 1<<20 {
			return true
		}
		switch kind {
		case websocket.MessageBinary:
			if len(b) == 0 {
				continue
			}
			if ctx.Err() != nil {
				return true
			}
			if _, err := stdin.Write(b); err != nil {
				return true
			}
		case websocket.MessageText:
			var v struct {
				dimensions
				Type  string `json:"type"`
				Name  string `json:"name"`
				Bytes int    `json:"bytes"`
				Seq   uint32 `json:"seq"`
			}
			if len(b) > 256 || json.Unmarshal(b, &v) != nil {
				return true
			}
			if v.Type == "close" {
				return true
			}
			// A browser cannot send a WebSocket Ping. After a missed
			// heartbeat it can check both directions without writing stdin.
			if v.Type == "probe" && ack != nil && v.Seq != 0 {
				if wire.control(ctx, map[string]any{"type": "pong", "seq": v.Seq}) != nil {
					return false
				}
				continue
			}
			if v.Type == "codec" && ack != nil && v.Name == outputCodec {
				if err := wire.enable(ctx); err != nil {
					return errors.Is(err, errInput)
				}
				continue
			}
			if v.Type == "ack" && ack != nil {
				if !ack(v.Bytes) {
					return true
				}
				continue
			}
			if v.Type != "resize" || !v.valid() {
				return true
			}
			if err := shell.WindowChange(v.Rows, v.Cols); err != nil {
				return true
			}
			record.size.Store(&v.dimensions)
		}
	}
}
