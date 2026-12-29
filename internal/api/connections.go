package api

import (
	"context"
	"crypto/rand"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"portal/internal/identity"
	"portal/internal/inventory"
	"portal/internal/remote"
	"portal/internal/store"
)

// Reserve transport capacity for monitoring, transfers and session cleanup.
// Limits include connections still completing the SSH handshake.
const (
	maxTerminals           = 48
	maxTerminalsPerAccount = 24
	maxTerminalsPerSession = 16
	maxTerminalsPerHost    = 4
)

type terminalInfo struct {
	ID            string     `json:"id"`
	Account       string     `json:"account"`
	IP            string     `json:"ip"`
	HostID        string     `json:"hostID"`
	Host          string     `json:"host"`
	Target        string     `json:"target"`
	Started       time.Time  `json:"started"`
	DetachedUntil *time.Time `json:"detachedUntil,omitempty"`
	Connected     bool       `json:"connected"`
	Current       bool       `json:"current"`
	LatencyMS     int64      `json:"latencyMs"`
	dimensions
}

type activeTerminal struct {
	// No shell command, scrollback or keypress history belongs here.
	info              terminalInfo
	userID, sessionID string
	cancel            context.CancelFunc
	online            atomic.Bool
	protected         atomic.Pointer[protectedPTY]
	detachedUntil     atomic.Int64
	latency           atomic.Int64
	size              atomic.Pointer[dimensions]
}

type terminalRegistry struct {
	mu    sync.Mutex
	items map[string]*activeTerminal
}

func (r *terminalRegistry) full(who identity.Session, host string) bool {
	if len(r.items) >= maxTerminals {
		return true
	}
	var perUser, perSession, perHost int
	for _, c := range r.items {
		if c.userID == who.Profile.ID {
			perUser++
		}
		if c.sessionID == who.ID {
			perSession++
		}
		if c.info.HostID == host {
			perHost++
		}
	}
	return perUser >= maxTerminalsPerAccount || perSession >= maxTerminalsPerSession || perHost >= maxTerminalsPerHost
}

func (r *terminalRegistry) available(who identity.Session, host string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.full(who, host)
}

func (r *terminalRegistry) reserve(who identity.Session, h inventory.Host, ip string, initial dimensions, cancel context.CancelFunc) (*activeTerminal, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.full(who, h.ID) {
		return nil, remote.ErrBusy
	}
	c := &activeTerminal{
		info:   terminalInfo{ID: rand.Text(), Account: who.User, IP: ip, HostID: h.ID, Host: h.Name, Target: h.User + "@" + h.Network(), Started: time.Now().UTC()},
		userID: who.Profile.ID, sessionID: who.ID, cancel: cancel,
	}
	c.size.Store(&initial)
	if r.items == nil {
		r.items = make(map[string]*activeTerminal)
	}
	r.items[c.info.ID] = c
	return c, nil
}

func (r *terminalRegistry) release(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.items, id)
}

func (c *activeTerminal) accessible(who identity.Session) bool {
	return who.Profile.CanOperate(c.info.HostID) && (who.Profile.ID == c.userID || who.Profile.Role == identity.Admin)
}

func (r *terminalRegistry) list(who identity.Session) []terminalInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]terminalInfo, 0, len(r.items))
	for _, c := range r.items {
		if !c.accessible(who) {
			continue
		}
		v := c.info
		v.Current = c.sessionID == who.ID
		v.Connected = c.online.Load()
		if until := c.detachedUntil.Load(); until > 0 {
			at := time.UnixMilli(until).UTC()
			v.DetachedUntil = &at
		}
		v.LatencyMS = c.latency.Load()
		v.dimensions = *c.size.Load()
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started.After(out[j].Started) })
	return out
}

func (r *terminalRegistry) lookup(who identity.Session, id string) *activeTerminal {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.items[id]
	if c == nil || !c.accessible(who) {
		return nil
	}
	return c
}

func (s *Server) connectionRoutes() {
	s.route("GET /api/terminals", signedIn, false, short, func(q *request) (any, error) {
		if q.session.Profile.Role == identity.Viewer {
			return nil, identity.ErrDenied
		}
		return s.terminals.list(q.session), nil
	})
	s.route("DELETE /api/terminals/{terminal}", signedIn, true, short, func(q *request) (any, error) {
		if q.session.Profile.Role == identity.Viewer {
			return nil, identity.ErrDenied
		}
		c := s.terminals.lookup(q.session, q.r.PathValue("terminal"))
		if c == nil {
			return nil, store.ErrNotFound
		}
		event := c.info.Account + " · " + c.info.Host + " · " + c.info.Target + " · " + c.info.ID
		if err := s.cfg.DB.Audit(q.actor(), "terminal.disconnect", event, "started"); err != nil {
			return nil, err
		}
		if err := q.ctx().Err(); err != nil {
			return nil, err
		}
		c.cancel()
		return nil, s.cfg.DB.Audit(q.actor(), "terminal.disconnect", event, "ok")
	})
}
