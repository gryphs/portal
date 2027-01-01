package api

import (
	"net/http"
	"strconv"
	"time"

	"portal/internal/identity"
	"portal/internal/monitor"
	"portal/internal/provenance"
	"portal/internal/remote"
	"portal/internal/store"
)

func cookie(w http.ResponseWriter, value string) {
	age := int(identity.AbsoluteTimeout.Seconds())
	if value == "" {
		age = -1
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: value, Path: "/", MaxAge: age,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func (s *Server) sessionInfo(a identity.Session) any {
	return struct {
		identity.Session
		ServerTime   time.Time `json:"serverTime"`
		Expires      time.Time `json:"expires"`
		HardLimit    time.Time `json:"hardLimit"`
		ProofExpires time.Time `json:"proofExpires"`
		Version      string    `json:"version"`
	}{a, time.Now().UTC(), a.Deadline(), a.HardLimit(), a.VerifiedAt.Add(identity.ProofTimeout), s.cfg.Version}
}

type proofInput struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

const short = 15 * time.Second

func (s *Server) accounts() {
	s.route("POST /api/login/challenge", public, false, short, func(q *request) (any, error) {
		if _, err := decode[struct{}](q); err != nil {
			return nil, err
		}
		return s.loginPoW.issue(q.ip)
	})
	s.route("POST /api/login", public, false, short, func(q *request) (any, error) {
		in, err := decode[struct {
			Name string     `json:"name"`
			PoW  loginProof `json:"pow"`
			proofInput
		}](q)
		if err != nil {
			return nil, err
		}
		if err := s.loginPoW.consume(in.PoW, q.ip); err != nil {
			return nil, err
		}
		a, token, err := s.auth.Login(in.Name, in.Password, in.Code, q.ip, q.r.UserAgent())
		if err != nil {
			return nil, err
		}
		if old, err := q.r.Cookie(cookieName); err == nil {
			if prev, err := s.auth.Lookup(old.Value); err == nil {
				s.auth.Revoke(prev, prev.ID, q.ip)
			}
		}
		cookie(q.w, token)
		return s.sessionInfo(a), nil
	})
	s.route("GET /api/session", account, false, short, func(q *request) (any, error) {
		return s.sessionInfo(q.session), nil
	})
	s.route("POST /api/logout", account, false, short, func(q *request) (any, error) {
		cookie(q.w, "")
		return nil, s.auth.Revoke(q.session, q.session.ID, q.ip)
	})
	s.route("POST /api/session/touch", account, false, short, func(q *request) (any, error) {
		if err := s.auth.Touch(q.session.ID); err != nil {
			return nil, err
		}
		q.session.LastActive = time.Now().UTC()
		return s.sessionInfo(q.session), nil
	})
	s.route("POST /api/session/verify", account, false, short, func(q *request) (any, error) {
		v, err := decode[proofInput](q)
		if err != nil {
			return nil, err
		}
		if err := s.auth.Reauthenticate(q.session, v.Password, v.Code, q.ip); err != nil {
			return nil, err
		}
		q.session.VerifiedAt = time.Now().UTC()
		q.session.LastActive = q.session.VerifiedAt
		return s.sessionInfo(q.session), nil
	})
	s.route("GET /api/sessions", signedIn, false, short, func(q *request) (any, error) {
		return s.auth.Devices(q.session, q.r.URL.Query().Get("all") == "1"), nil
	})
	s.route("DELETE /api/sessions/{id}", signedIn, false, short, func(q *request) (any, error) {
		id := q.r.PathValue("id")
		if id == q.session.ID {
			cookie(q.w, "")
		}
		return nil, s.auth.Revoke(q.session, id, q.ip)
	})
	s.route("PUT /api/password", account, true, short, func(q *request) (any, error) {
		in, err := decode[struct {
			Old string `json:"oldPassword"`
			New string `json:"newPassword"`
		}](q)
		if err != nil {
			return nil, err
		}
		if err := s.auth.ChangePassword(q.session, q.ip, in.Old, in.New); err != nil {
			return nil, err
		}
		cookie(q.w, "")
		return nil, nil
	})
	s.route("PUT /api/account/name", signedIn, true, short, s.renameAccount)
	s.route("POST /api/mfa/begin", enrollment, false, short, func(q *request) (any, error) {
		in, err := decode[struct {
			Password string `json:"password"`
		}](q)
		if err != nil {
			return nil, err
		}
		return s.auth.BeginMFA(q.session, q.ip, in.Password)
	})
	s.route("POST /api/mfa/confirm", enrollment, false, short, func(q *request) (any, error) {
		in, err := decode[struct {
			Code string `json:"code"`
		}](q)
		if err != nil {
			return nil, err
		}
		codes, err := s.auth.FinishMFA(q.session, q.ip, in.Code)
		if err != nil {
			return nil, err
		}
		cookie(q.w, "")
		return map[string]any{"codes": codes}, nil
	})
	s.route("GET /api/mfa", signedIn, false, short, func(q *request) (any, error) {
		return s.auth.Factors(q.session)
	})
	s.route("POST /api/mfa/recovery", signedIn, false, short, func(q *request) (any, error) {
		v, err := decode[proofInput](q)
		if err != nil {
			return nil, err
		}
		codes, err := s.auth.ReplaceRecovery(q.session, q.ip, v.Password, v.Code)
		if err != nil {
			return nil, err
		}
		cookie(q.w, "")
		return map[string]any{"codes": codes}, nil
	})
	s.route("GET /api/policy", admin, false, short, func(q *request) (any, error) {
		return s.auth.Policy(q.session)
	})
	s.route("PUT /api/policy", admin, false, short, func(q *request) (any, error) {
		v, err := decode[struct {
			proofInput
			identity.Policy
		}](q)
		if err != nil {
			return nil, err
		}
		return s.auth.SetPolicy(q.session, q.ip, v.Password, v.Code, v.Policy)
	})
	s.route("DELETE /api/mfa", signedIn, false, short, func(q *request) (any, error) {
		v, err := decode[proofInput](q)
		if err != nil {
			return nil, err
		}
		if err := s.auth.DisableMFA(q.session, q.ip, v.Password, v.Code); err != nil {
			return nil, err
		}
		cookie(q.w, "")
		return nil, nil
	})
	s.route("GET /api/members", admin, false, short, func(q *request) (any, error) {
		return s.auth.Accounts(q.session)
	})
	s.route("POST /api/members", admin, true, short, func(q *request) (any, error) {
		in, err := decode[struct {
			Name     string `json:"name"`
			Password string `json:"password"`
			identity.Access
		}](q)
		if err != nil {
			return nil, err
		}
		return s.auth.Create(q.session, q.ip, in.Name, in.Password, in.Access)
	})
	s.route("PUT /api/members/{id}", admin, true, short, func(q *request) (any, error) {
		in, err := decode[struct {
			Revision uint64 `json:"revision"`
			identity.AccessChange
		}](q)
		if err != nil {
			return nil, err
		}
		return nil, s.auth.Edit(q.session, q.ip, q.r.PathValue("id"), in.Revision, &in.AccessChange)
	})
	s.route("PUT /api/members/{id}/name", admin, true, short, s.renameAccount)
	s.route("DELETE /api/members/{id}", admin, true, short, func(q *request) (any, error) {
		in, err := decode[revisionInput](q)
		if err != nil {
			return nil, err
		}
		return nil, s.auth.Edit(q.session, q.ip, q.r.PathValue("id"), in.Revision, nil)
	})
	s.route("GET /api/audit", admin, false, short, s.audit)
	s.route("POST /api/audit/export", admin, true, 2*time.Minute, s.exportAudit)
	s.route("POST /api/audit/verify", admin, true, 2*time.Minute, s.verifyAudit)
	s.route("GET /api/system/{document}", admin, false, short, func(q *request) (any, error) {
		var name, mime string
		switch q.r.PathValue("document") {
		case "sbom":
			name, mime = provenance.SBOM, "application/json"
		case "notices":
			name, mime = provenance.Notices, "text/plain; charset=utf-8"
		default:
			return nil, store.ErrNotFound
		}
		data, err := provenance.Read(name)
		if err != nil {
			return nil, store.ErrNotFound
		}
		q.w.Header().Set("Content-Type", mime)
		q.w.Header().Set("Content-Disposition", "attachment; filename="+strconv.Quote(name))
		q.w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		q.sent = true
		_, err = q.w.Write(data)
		return nil, err
	})
	s.route("GET /api/system", admin, false, short, func(q *request) (any, error) {
		var ingress any
		if s.cfg.IngressStats != nil {
			ingress = s.cfg.IngressStats()
		}
		return map[string]any{
			"ingress": ingress, "sshTools": s.nodes.SSHStats(),
			"version": s.cfg.Version, "inventory": provenance.Available(), "certificate": s.cfg.TLS.Info(), "sshNetworks": s.cfg.SSH.Networks,
			"webNetworks": s.cfg.Ingress.Prefixes(), "proxyDomains": s.cfg.Ingress.ProxyDomains(), "clientIP": q.ip,
			"eventLimit": store.RetainedEvents, "idleSeconds": identity.IdleTimeout.Seconds(),
			"sessionSeconds": identity.AbsoluteTimeout.Seconds(), "sampleSeconds": monitor.Interval.Seconds(),
			"maxConnections": remote.MaxActive, "historyWriteFailed": s.sampler.PersistenceFailed(),
		}, nil
	})
}

func (s *Server) renameAccount(q *request) (any, error) {
	in, err := decode[struct {
		Name string `json:"name"`
		revisionInput
	}](q)
	if err != nil {
		return nil, err
	}
	id := q.r.PathValue("id")
	if id == "" {
		id = q.session.Profile.ID
	}
	if err := s.auth.Rename(q.session, q.ip, id, in.Revision, in.Name); err != nil {
		return nil, err
	}
	if id == q.session.Profile.ID {
		cookie(q.w, "")
	}
	return nil, nil
}

func (s *Server) audit(q *request) (any, error) {
	params := q.r.URL.Query()
	var before uint64
	if v := params.Get("before"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return nil, errInput
		}
		before = n
	}
	limit := 50
	if v := params.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			return nil, errInput
		}
		limit = n
	}
	filter := auditFilter{Text: params.Get("q"), Result: params.Get("result"), From: params.Get("from"), Until: params.Get("until")}
	match, err := filter.match()
	if err != nil {
		return nil, err
	}
	var events []store.Event
	err = s.exclusive("audit:"+q.session.ID, func() error {
		var err error
		events, err = s.cfg.DB.EventsContext(q.ctx(), before, limit+1, match)
		return err
	})
	if err != nil {
		return nil, err
	}
	more := len(events) > limit
	if more {
		events = events[:limit]
	}
	return map[string]any{"events": events, "more": more}, nil
}
