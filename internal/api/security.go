package api

import "net/http"

// Keep the cached assessment separate from the live Fail2Ban preflight.
// Both reads are scoped to this operator and the exact inventory revision.
func (s *Server) securityProbe(q *request) (any, error) {
	h, err := s.toolHost(q, true)
	if err != nil {
		return nil, err
	}
	if q.r.URL.RawQuery != "" {
		return nil, errInput
	}
	if q.r.Method == http.MethodGet {
		return s.sampler.Security(h.ID, h.Revision)
	}
	if _, err := decode[struct{}](q); err != nil {
		return nil, err
	}
	target := h.Name + " · " + h.Network()
	if err := s.cfg.DB.Audit(q.actor(), "security.probe", target, "started"); err != nil {
		return nil, err
	}
	state, err := s.sampler.ProbeNow(q.ctx(), h.ID, h.Revision)
	if auditErr := s.cfg.DB.Audit(q.actor(), "security.probe", target, auditOutcome(err)); auditErr != nil {
		return nil, auditErr
	}
	return state, err
}
