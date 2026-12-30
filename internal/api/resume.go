package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/coder/websocket"

	"portal/internal/identity"
	"portal/internal/inventory"
	"portal/internal/remote"
)

const resumeGrace = 45 * time.Second

var (
	errResumeWait = errors.New("previous terminal transport is still active")
	errResumeGone = errors.New("the terminal can no longer be resumed")
)

// A recovery secret belongs to one PTY and one login. It cannot authorize
// a new SSH connection. Only its digest lives on the server. Every handshake
// still requires a single-use ticket, scoped to the current detach generation.
type resumeInput struct {
	ID       string `json:"id"`
	Secret   string `json:"secret"`
	Revision uint64 `json:"revision"`
	Received uint64 `json:"received"`
	Codec    string `json:"codec,omitempty"`
}

type protectedPTY struct {
	server   *Server
	record   *activeTerminal
	ctx      context.Context
	cancel   context.CancelFunc
	shell    *remote.Terminal
	stdin    io.Writer
	stream   *streamOutput
	revision uint64
	digest   [32]byte

	mu      sync.Mutex
	epoch   uint64
	wire    chan struct{}
	expires time.Time
	timer   *time.Timer
	ended   bool
}

func (s *Server) protected(q *request, id string, revision uint64) *protectedPTY {
	r := s.terminals.lookup(q.session, id)
	if r == nil || r.sessionID != q.session.ID || r.info.HostID != q.hostID() {
		return nil
	}
	p := r.protected.Load()
	if p == nil || p.revision != revision || p.ctx.Err() != nil {
		return nil
	}
	return p
}

func (s *Server) recoverTerminal(q *request) (any, error) {
	input, err := decode[resumeInput](q)
	if err != nil {
		return nil, err
	}
	if input.Codec != "" && input.Codec != outputCodec {
		return nil, errInput
	}
	p := s.protected(q, input.ID, input.Revision)
	digest := sha256.Sum256([]byte(input.Secret))
	if p == nil || subtle.ConstantTimeCompare(digest[:], p.digest[:]) != 1 {
		return nil, errResumeGone
	}
	if q.r.Method == "DELETE" {
		p.cancel()
		return nil, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ended || p.ctx.Err() != nil {
		return nil, errResumeGone
	}
	if p.wire != nil {
		return nil, errResumeWait
	}
	if !p.expires.After(time.Now()) || !p.stream.contains(input.Received) {
		return nil, errResumeGone
	}
	value, err := s.tickets.issue(ticket{session: q.session.ID, host: q.hostID(), revision: p.revision,
		resumeID: input.ID, epoch: p.epoch, offset: input.Received, packed: input.Codec == outputCodec})
	if err != nil {
		return nil, err
	}
	return map[string]string{"ticket": value}, nil
}

func (s *Server) resumeTerminal(q *request, v ticket, h inventory.Host) (any, error) {
	p := s.protected(q, v.resumeID, h.Revision)
	if p == nil {
		return nil, errResumeGone
	}
	wire, err := p.claim(v.epoch, v.offset)
	if err != nil {
		return nil, err
	}
	target := h.Name + " · " + p.record.info.ID
	if err := s.cfg.DB.Audit(q.actor(), "terminal.resume", target, "started"); err != nil {
		p.release(wire, false)
		return nil, err
	}
	q.sent = true
	ws, err := websocket.Accept(q.w, q.r, &websocket.AcceptOptions{Subprotocols: []string{terminalProtocol}})
	if err != nil {
		p.release(wire, false)
		s.cfg.DB.Audit(q.actor(), "terminal.resume", target, "failed")
		return nil, nil
	}
	if err := s.cfg.DB.Audit(q.actor(), "terminal.resume", target, "ok"); err != nil {
		p.cancel()
		ws.CloseNow()
		p.release(wire, false)
		return nil, nil
	}
	p.serve(s.terminalWire(q, ws), wire, v.offset, "", v.packed)
	return nil, nil
}

func (p *protectedPTY) claim(epoch, offset uint64) (chan struct{}, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil || p.ended || epoch != p.epoch || p.wire != nil || !p.expires.After(time.Now()) || !p.stream.contains(offset) {
		return nil, errResumeGone
	}
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	p.wire = make(chan struct{})
	p.epoch++
	return p.wire, nil
}

// release starts a grace period only for unexpected transport loss. A failed
// reattach before the ready frame cannot extend an existing grace period.
func (p *protectedPTY) release(wire chan struct{}, ready bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.wire != wire {
		return
	}
	close(wire)
	p.wire = nil
	if p.ended || p.ctx.Err() != nil {
		return
	}
	if !ready && p.expires.IsZero() {
		p.cancel()
		return
	}
	if ready {
		p.expires = time.Now().Add(resumeGrace)
	}
	p.record.detachedUntil.Store(p.expires.UnixMilli())
	p.record.latency.Store(0)
	epoch := p.epoch
	p.timer = time.AfterFunc(time.Until(p.expires), func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.wire == nil && p.epoch == epoch && !p.ended {
			p.ended = true
			p.cancel()
		}
	})
}

func (p *protectedPTY) serve(transport *terminalWire, wire chan struct{}, offset uint64, secret string, packed bool) {
	ws := transport.ws
	ready := false
	defer func() { p.release(wire, ready) }()
	defer ws.CloseNow()
	ctx, detach := context.WithCancel(p.ctx)
	defer detach()
	ws.SetReadLimit(32 << 10)
	msg := map[string]any{
		"type": "ready", "id": p.record.info.ID, "resumed": secret == "",
		"grace": int(resumeGrace.Seconds()), "codec": outputCodec, "heartbeat": true,
	}
	if secret != "" {
		msg["secret"] = secret
	}
	if err := transport.control(ctx, msg); err != nil {
		return
	}
	clear(msg)
	secret = ""
	// A browser with a warm decoder can opt in on its single-use resume
	// ticket. Compress the backlog from byte one without waiting another RTT.
	if packed && transport.enable(ctx) != nil {
		return
	}
	ready = true
	p.record.detachedUntil.Store(0)
	p.stream.attach(transport)
	defer p.stream.attach(nil)
	var wg sync.WaitGroup
	wg.Go(func() {
		defer detach()
		if p.server.readTerminal(ctx, transport, p.shell, p.stdin, p.record, p.stream.acknowledge) {
			// Explicit close, revocation and protocol violations never detach.
			p.cancel()
		}
	})
	wg.Go(func() { transport.keep(ctx, detach, p.record) })
	p.pump(ctx, transport, offset)
	detach()
	// SSH stdin can be blocked while a remote program is not reading.
	// A stuck writer must not outlive the session or overlap its successor.
	watchdog := time.AfterFunc(5*time.Second, p.cancel)
	wg.Wait()
	watchdog.Stop()
}

func (p *protectedPTY) pump(ctx context.Context, wire *terminalWire, offset uint64) {
	buf := make([]byte, terminalFrame)
	defer clear(buf)
	for {
		n, code, err := p.stream.read(ctx, offset, buf)
		if errors.Is(err, io.EOF) {
			wire.control(ctx, map[string]any{"type": "exit", "code": code})
			return
		}
		if err != nil {
			return
		}
		if err := wire.write(ctx, buf[:n]); err != nil {
			return
		}
		offset += uint64(n)
	}
}

// run owns the one SSH session, even when the first HTTP connection is
// gone. Its parent is the authenticated login and the inventory lease.
// Neither a resumed browser nor another administrator can change the target.
func (s *Server) runProtected(ctx context.Context, cancel context.CancelFunc, transport *terminalWire,
	record *activeTerminal, shell *remote.Terminal, stdin io.Writer, stream *streamOutput, revision uint64) error {
	secret := rand.Text() + rand.Text()
	first := make(chan struct{})
	p := &protectedPTY{server: s, record: record, ctx: ctx, cancel: cancel, shell: shell, stdin: stdin, stream: stream,
		revision: revision, digest: sha256.Sum256([]byte(secret)), wire: first, epoch: 1}
	record.protected.Store(p)
	go p.serve(transport, first, 0, secret, false)
	secret = ""
	exit := shell.Wait()
	p.mu.Lock()
	p.ended = true
	if p.timer != nil {
		p.timer.Stop()
	}
	active := p.wire
	p.mu.Unlock()
	stream.finish(exit)
	if active != nil {
		// Allow a slow attachment to drain the bounded tail through its
		// ACK window, up to the longest terminal write deadline.
		watchdog := time.AfterFunc(24*time.Second, cancel)
		<-active
		watchdog.Stop()
	}
	record.protected.Store(nil)
	stream.clear()
	return ctx.Err()
}

// protectedContext is intentionally independent of the first WebSocket's
// TCP lifetime. Revocation and platform shutdown still cancel it immediately.
func protectedContext(s *Server, user identity.Session) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(user.Context)
	stop := context.AfterFunc(s.ctx, cancel)
	return ctx, func() { stop(); cancel() }
}
