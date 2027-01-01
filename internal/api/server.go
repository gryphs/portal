// Package api implements Portal's same-origin HTTPS and WebSocket API.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"portal/internal/identity"
	"portal/internal/inventory"
	"portal/internal/linux"
	"portal/internal/monitor"
	"portal/internal/remote"
	"portal/internal/store"
	"portal/internal/transport"
)

const cookieName = "__Host-portal"

type Config struct {
	DB           *store.DB
	TLS          *transport.Manager
	SSH          remote.Policy
	Ingress      transport.Ingress
	IngressStats func() transport.IngressStats
	Web          http.Handler
	Version      string
}

type Server struct {
	cfg       Config
	auth      *identity.Service
	nodes     *inventory.Service
	sampler   *monitor.Monitor
	mux       *http.ServeMux
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	closed    bool
	wg        sync.WaitGroup
	slots     chan struct{}
	loginPoW  *loginWork
	tickets   ticketStore
	approvals approvalStore
	disks     diskCache
	terminals terminalRegistry
	locks     map[string]bool
}

func New(parent context.Context, cfg Config) (*Server, error) {
	ctx, cancel := context.WithCancel(parent)
	s := &Server{cfg: cfg, loginPoW: newLoginWork(), auth: identity.New(cfg.DB), nodes: inventory.New(cfg.DB, cfg.SSH), ctx: ctx, cancel: cancel,
		mux: http.NewServeMux(), slots: make(chan struct{}, 128), locks: make(map[string]bool)}
	sampler, err := monitor.StartPersistent(ctx, s.nodes, cfg.DB)
	if err != nil {
		cancel()
		s.nodes.Close()
		s.auth.Close()
		return nil, err
	}
	s.sampler = sampler
	s.accounts()
	s.hosts()
	s.alertRoutes()
	s.modules()
	s.terminalRoutes()
	s.snippetRoutes()
	s.connectionRoutes()
	s.diagnosticRoutes()
	s.wg.Go(s.sweep)
	return s, nil
}

func (s *Server) sweep() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.auth.Sweep()
			s.nodes.Sweep()
			s.loginPoW.clean()
			s.tickets.clean()
			s.approvals.clean()
			s.disks.clean()
		}
	}
}

func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.cancel()
	s.auth.Close()
	s.sampler.Close()
	s.nodes.Close()
	s.wg.Wait()
}

func clientIP(r *http.Request) string {
	// Never trust client-supplied forwarding headers.
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return "unknown"
	}
	return host
}

func headers(h http.Header, host string) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Strict-Transport-Security", "max-age=86400")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' wss://"+host+"; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'")
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	proxied := s.cfg.Ingress.AcceptProxy(r)
	if r.TLS == nil || (!proxied && (!s.cfg.Ingress.Allows(r.RemoteAddr) || !s.cfg.TLS.AcceptHost(r.Host))) {
		reject(w, errOrigin)
		return
	}
	// Browsers normally omit :443. Keep CSP, the API and the WebSocket
	// library on the same authority even if a proxy includes the port.
	if proxied {
		host := strings.TrimSuffix(r.Host, ":443")
		if strings.EqualFold(r.Header.Get("Origin"), "https://"+host+":443") {
			host += ":443"
		}
		if host != r.Host {
			r = r.WithContext(r.Context())
			r.Host = host
		}
	}
	headers(w.Header(), r.Host)
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		if s.cfg.Web == nil {
			http.NotFound(w, r)
			return
		}
		s.cfg.Web.ServeHTTP(w, r)
		return
	}
	if len(r.URL.RequestURI()) > 16384 || r.Method == http.MethodHead {
		reject(w, errInput)
		return
	}
	origin := r.Header.Values("Origin")
	needsOrigin := r.Method != http.MethodGet || strings.HasSuffix(r.URL.Path, "/terminal") || r.URL.Path == "/api/diagnostics/ws"
	if (needsOrigin || len(origin) > 0) && (len(origin) != 1 || !strings.EqualFold(origin[0], "https://"+r.Host)) {
		reject(w, errOrigin)
		return
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "none" && site != "same-origin" {
		reject(w, errOrigin)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		reject(w, remote.ErrBusy)
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		reject(w, context.Canceled)
		return
	}
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()
	defer func() {
		if recover() != nil {
			// A panic might include attacker-controlled text or secrets. Do not
			// print the value, request body, headers, or stack arguments.
			slog.Error("request handler panic", "route", r.Pattern)
			reject(w, errors.New("handler failure"))
		}
	}()
	s.mux.ServeHTTP(w, r)
}

type permission int

const (
	public permission = iota
	account
	enrollment
	signedIn
	admin
	hostView
	hostOperate
	hostTool
	hostWrite
)

type request struct {
	w          http.ResponseWriter
	r          *http.Request
	session    identity.Session
	ip         string
	sent       bool
	toolHost   string
	toolAccess linux.Access
	preview    bool
}

func (q *request) actor() store.Actor   { return store.Actor{Name: q.session.User, IP: q.ip} }
func (q *request) ctx() context.Context { return q.r.Context() }
func (q *request) hostID() string       { return q.r.PathValue("host") }

func decode[T any](q *request) (T, error) {
	var v T
	kind, _, err := mime.ParseMediaType(q.r.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" {
		return v, errInput
	}
	d := json.NewDecoder(q.r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			return v, remote.ErrLimit
		}
		return v, errInput
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return v, errInput
	}
	return v, nil
}

func (s *Server) authorize(q *request, p permission, proof bool) error {
	if p == public {
		return nil
	}
	token, err := q.r.Cookie(cookieName)
	if err != nil {
		return identity.ErrExpired
	}
	session, err := s.auth.Lookup(token.Value)
	if err != nil {
		return err
	}
	// The non-secret page identity protects an old tab from reading the
	// newly signed-in account's data when a shared cookie changes. It never
	// replaces the cookie, CSRF check, or a terminal ticket.
	if expected := q.r.Header.Get("X-Portal-Session"); expected != "" && expected != session.ID {
		return identity.ErrExpired
	}
	q.session = session
	if q.r.Method != http.MethodGet && !session.ValidCSRF(q.r.Header.Get("X-Portal-CSRF")) {
		return errCSRF
	}
	user := session.Profile
	if user.MustChange && p != account {
		return errChange
	}
	if user.NeedsMFA() && p != account && p != enrollment {
		return identity.ErrMFAPolicy
	}
	switch p {
	case admin:
		if user.Role != identity.Admin {
			return identity.ErrDenied
		}
	case hostView:
		if !user.CanSee(q.hostID()) {
			return identity.ErrDenied
		}
	case hostOperate, hostTool, hostWrite:
		if !user.CanOperate(q.hostID()) {
			return identity.ErrDenied
		}
	}
	if proof && !session.Fresh(time.Now()) {
		return identity.ErrProof
	}
	switch p {
	case hostTool:
		q.toolHost = q.hostID()
		q.toolAccess = linux.Read
	case hostWrite:
		if q.r.Method != http.MethodPost {
			return identity.ErrDenied
		}
		q.toolHost = q.hostID()
		q.toolAccess = linux.Write
	}
	return nil
}

type handler func(*request) (any, error)

func (s *Server) route(pattern string, p permission, proof bool, timeout time.Duration, fn handler) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		q := &request{w: w, r: r, ip: clientIP(r)}
		if err := s.authorize(q, p, proof); err != nil {
			if errors.Is(err, identity.ErrDenied) {
				s.cfg.DB.Audit(q.actor(), "access.denied", pattern, "denied")
			}
			reject(w, err)
			return
		}
		if p == hostTool || p == hostWrite || pattern == "POST /api/hosts/probe" {
			release, err := s.nodes.BeginToolRequest(q.session.Profile.ID)
			if err != nil {
				reject(w, err)
				return
			}
			defer release()
		}
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		stop := context.AfterFunc(s.ctx, cancel)
		defer stop()
		if q.session.Context != nil {
			watch := context.AfterFunc(q.session.Context, cancel)
			defer watch()
		}
		if timeout != 0 {
			var end context.CancelFunc
			ctx, end = context.WithTimeout(ctx, timeout)
			defer end()
			ctl := http.NewResponseController(w)
			ctl.SetReadDeadline(time.Now().Add(min(timeout, 15*time.Second)))
			ctl.SetWriteDeadline(time.Now().Add(timeout + 10*time.Second))
		}
		q.r = r.WithContext(ctx)
		limit := int64(128 << 10)
		switch pattern {
		case "POST /api/login/challenge", "POST /api/login":
			limit = 8 << 10
		case "POST /api/workspaces":
			limit = 16 << 10
		case "POST /api/hosts/{host}/files", "POST /api/hosts/{host}/files/preview":
			limit = 7 << 20
		case "POST /api/hosts/{host}/files/upload":
			limit = 512 << 20
			http.NewResponseController(w).SetReadDeadline(time.Now().Add(timeout))
		}
		q.r.Body = http.MaxBytesReader(w, q.r.Body, limit)
		result, err := fn(q)
		if q.sent {
			return
		}
		if err != nil {
			reject(w, err)
			return
		}
		if result == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
}

func (s *Server) exclusive(key string, fn func() error) error {
	s.mu.Lock()
	if s.locks[key] {
		s.mu.Unlock()
		return remote.ErrBusy
	}
	s.locks[key] = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.locks, key); s.mu.Unlock() }()
	return fn()
}
