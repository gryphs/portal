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
	"golang.org/x/crypto/ssh"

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

func (d dimensions) valid() bool { return d.Cols >= 2 && d.Cols <= 500 && d.Rows >= 1 && d.Rows <= 250 }

type ticket struct {
	session       string
	host          string
	revision      uint64
	size          dimensions
	flow          bool
	protected     bool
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
	opened := false
	err = s.nodes.Use(ctx, h.ID, true, func(live context.Context, conn *remote.Connection) error {
		if conn.Revision != v.revision {
			return store.ErrConflict
		}
		if err := conn.Socket.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			return remote.ErrConnect
		}
		shell, err := conn.NewSession()
		if err != nil {
			return remote.ErrConnect
		}
		defer shell.Close()
		stdin, err := shell.StdinPipe()
		if err != nil {
			return remote.ErrConnect
		}
		var stream *streamOutput
		var ack func(int) bool
		if v.protected {
			stream = &streamOutput{ctx: live}
			shell.Stdout = stream
			shell.Stderr = stream
		} else {
			output := &terminalOutput{ctx: live, ws: ws, cancel: cancel}
			if v.flow {
				output.window = &outputWindow{}
				ack = output.window.acknowledge
			}
			shell.Stdout = output
			shell.Stderr = output
		}
		if err := shell.RequestPty("xterm-256color", v.size.Rows, v.size.Cols, ssh.TerminalModes{
			ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 38400, ssh.TTY_OP_OSPEED: 38400,
		}); err != nil {
			return remote.ErrConnect
		}
		if err := shell.Shell(); err != nil {
			return remote.ErrConnect
		}
		if err := conn.Socket.SetDeadline(time.Time{}); err != nil {
			return remote.ErrConnect
		}
		if err := s.cfg.DB.Audit(q.actor(), "terminal.open", target, "ok"); err != nil {
			return err
		}
		opened = true
		record.online.Store(true)
		if stream != nil {
			return s.runProtected(live, cancel, ws, record, shell, stdin, stream, v.revision)
		}
		if err := sendControl(live, ws, map[string]string{"type": "ready", "id": record.info.ID}); err != nil {
			return err
		}
		go func() {
			defer cancel()
			s.readTerminal(live, ws, shell, stdin, record, ack)
		}()
		go keepTerminal(live, ws, cancel, record)
		err = shell.Wait()
		if live.Err() != nil {
			return live.Err()
		}
		exit := exitCode(err)
		sendControl(live, ws, map[string]any{"type": "exit", "code": exit})
		return nil
	})
	if !opened {
		s.cfg.DB.Audit(q.actor(), "terminal.open", target, "failed")
		if err != nil && ctx.Err() == nil {
			p := describe(err)
			sendControl(ctx, ws, map[string]string{"type": "error", "code": p.Code, "message": p.Message})
		}
	} else {
		s.cfg.DB.Audit(q.actor(), "terminal.close", target, "ok")
	}
	return nil, nil
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var exit *ssh.ExitError
	if errors.As(err, &exit) {
		return exit.ExitStatus()
	}
	return -1
}

func sendControl(ctx context.Context, ws *websocket.Conn, value any) error {
	deadline, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return ws.Write(deadline, websocket.MessageText, b)
}

type terminalOutput struct {
	window *outputWindow
	ctx    context.Context
	ws     *websocket.Conn
	cancel context.CancelFunc
}

func (out *terminalOutput) Write(b []byte) (int, error) {
	if out.window != nil {
		if err := out.window.reserve(out.ctx, len(b)); err != nil {
			return 0, err
		}
	}
	ctx, cancel := context.WithTimeout(out.ctx, 10*time.Second)
	defer cancel()
	if err := out.ws.Write(ctx, websocket.MessageBinary, b); err != nil {
		out.cancel()
		return 0, err
	}
	return len(b), nil
}

func keepTerminal(ctx context.Context, ws *websocket.Conn, cancel context.CancelFunc, record *activeTerminal) {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ping, stop := context.WithTimeout(ctx, 8*time.Second)
			start := time.Now()
			err := ws.Ping(ping)
			stop()
			if err != nil {
				cancel()
				return
			}
			ms := max(1, time.Since(start).Milliseconds())
			record.latency.Store(ms)
			if sendControl(ctx, ws, map[string]any{"type": "latency", "ms": ms}) != nil {
				cancel()
				return
			}
		}
	}
}

// Binary frames contain PTY bytes. Text frames are resize or flow control,
// never shell commands. Only real input extends the idle timeout.
func (s *Server) readTerminal(ctx context.Context, ws *websocket.Conn, shell *ssh.Session, stdin io.Writer, record *activeTerminal, ack func(int) bool) bool {
	start := time.Now()
	var touched time.Time
	frames, n := 0, 0
	for {
		kind, b, err := ws.Read(ctx)
		if err != nil {
			status := websocket.CloseStatus(err)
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
			if now.Sub(touched) > 5*time.Second {
				if err := s.auth.Touch(record.sessionID); err != nil {
					return true
				}
				touched = now
			}
			if _, err := stdin.Write(b); err != nil {
				return true
			}
		case websocket.MessageText:
			var v struct {
				dimensions
				Type  string `json:"type"`
				Bytes int    `json:"bytes"`
			}
			if len(b) > 256 || json.Unmarshal(b, &v) != nil {
				return true
			}
			if v.Type == "close" {
				return true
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
