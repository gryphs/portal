package api

import (
	"strconv"

	"portal/internal/alerts"
	"portal/internal/identity"
	"portal/internal/store"
)

func alertTarget(q *request) (alerts.Target, error) {
	rev, err := strconv.ParseUint(q.r.Header.Get("X-Portal-Revision"), 10, 64)
	if err != nil || rev == 0 {
		return alerts.Target{}, store.ErrConflict
	}
	return alerts.Target{Host: q.hostID(), Revision: rev}, nil
}

func (s *Server) alertRoutes() {
	service := s.sampler.Alerts()
	s.route("GET /api/alerts/summary", signedIn, false, short, func(q *request) (any, error) {
		return service.Report(q.session.Profile.Access, "", true).Summary, nil
	})
	s.route("GET /api/alerts", signedIn, false, short, func(q *request) (any, error) {
		host := q.r.URL.Query().Get("host")
		if host != "" && !q.session.Profile.CanSee(host) {
			return nil, identity.ErrDenied
		}
		return service.Report(q.session.Profile.Access, host, false), nil
	})
	s.route("PUT /api/alerts/rules", admin, true, short, func(q *request) (any, error) {
		rules, err := decode[alerts.Rules](q)
		if err != nil {
			return nil, err
		}
		return service.SetRules(q.ctx(), q.session, q.ip, rules)
	})
	s.route("POST /api/hosts/{host}/alerts/ack", hostOperate, false, short, func(q *request) (any, error) {
		target, err := alertTarget(q)
		if err != nil {
			return nil, err
		}
		in, err := decode[struct {
			ID string `json:"id"`
		}](q)
		if err != nil || in.ID == "" {
			return nil, errInput
		}
		return nil, service.Acknowledge(q.ctx(), q.session, q.ip, target, in.ID)
	})
	s.route("POST /api/hosts/{host}/alerts/silence", admin, true, short, func(q *request) (any, error) {
		target, err := alertTarget(q)
		if err != nil {
			return nil, err
		}
		in, err := decode[struct {
			Previous string `json:"previous"`
			Minutes  *int   `json:"minutes"`
		}](q)
		if err != nil || in.Minutes == nil {
			return nil, errInput
		}
		return nil, service.Silence(q.ctx(), q.session, q.ip, target, in.Previous, *in.Minutes)
	})
}
