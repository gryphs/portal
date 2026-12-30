package api

import (
	"slices"
	"strconv"
	"time"

	"portal/internal/inventory"
	"portal/internal/monitor"
	"portal/internal/remote"
	"portal/internal/store"
)

type revisionInput struct {
	Revision uint64 `json:"revision"`
}

type hostViewModel struct {
	inventory.Host
	State    monitor.State            `json:"state"`
	Security *monitor.SecuritySummary `json:"security,omitempty"`
}

func (s *Server) summary(h inventory.Host, operator bool) hostViewModel {
	status := s.sampler.State(h.ID)
	if status.Current != nil {
		compact := *status.Current
		compact.Mounts = nil
		status.Current = &compact
	}
	out := hostViewModel{Host: h, State: status}
	if operator {
		out.Security = s.sampler.SecuritySummary(h.ID, h.Revision)
	}
	return out
}

func (s *Server) hosts() {
	s.route("GET /api/metrics", signedIn, false, short, func(q *request) (any, error) {
		hosts, err := s.nodes.List(q.session.Profile.Access)
		if err != nil {
			return nil, err
		}
		if params := q.r.URL.Query(); params.Has("group") {
			group := params.Get("group")
			if len(group) > 160 || len(params["group"]) != 1 {
				return nil, errInput
			}
			hosts = slices.DeleteFunc(hosts, func(h inventory.Host) bool { return h.Group != group })
		}
		return s.metrics(q, hosts)
	})
	s.route("GET /api/hosts/{host}/metrics", hostView, false, short, func(q *request) (any, error) {
		h, err := s.nodes.Host(q.hostID())
		if err != nil {
			return nil, err
		}
		if rev := q.r.Header.Get("X-Portal-Revision"); rev != "" && rev != strconv.FormatUint(h.Revision, 10) {
			return nil, store.ErrConflict
		}
		return s.metrics(q, []inventory.Host{h})
	})
	s.route("GET /api/hosts", signedIn, false, short, func(q *request) (any, error) {
		hosts, err := s.nodes.List(q.session.Profile.Access)
		if err != nil {
			return nil, err
		}
		list := make([]hostViewModel, len(hosts))
		for i, h := range hosts {
			list[i] = s.summary(h, q.session.Profile.CanOperate(h.ID))
		}
		return list, nil
	})
	s.route("POST /api/hosts/probe", admin, true, short, func(q *request) (any, error) {
		ep, err := decode[remote.Endpoint](q)
		if err != nil {
			return nil, err
		}
		return s.nodes.Probe(q.ctx(), ep, q.actor())
	})
	s.route("POST /api/hosts", admin, true, 20*time.Second, s.saveHost)
	s.route("PUT /api/hosts/{host}", admin, true, 20*time.Second, s.saveHost)
	s.route("DELETE /api/hosts/{host}", admin, true, short, func(q *request) (any, error) {
		in, err := decode[revisionInput](q)
		if err != nil {
			return nil, err
		}
		id := q.hostID()
		err = s.exclusive("host:"+id, func() error {
			if err := s.nodes.Delete(q.ctx(), id, in.Revision, q.actor()); err != nil {
				return err
			}
			s.sampler.Delete(id)
			return nil
		})
		return nil, err
	})
	s.route("GET /api/hosts/{host}", hostView, false, short, func(q *request) (any, error) {
		h, err := s.nodes.Host(q.hostID())
		if err != nil {
			return nil, err
		}
		h = h.ForAccess(q.session.Profile.Access)
		return map[string]any{"host": h, "state": s.sampler.State(h.ID), "history": s.sampler.History(h.ID)}, nil
	})
	s.route("POST /api/hosts/{host}/refresh", hostTool, false, 20*time.Second, func(q *request) (any, error) {
		return s.sampler.Refresh(q.ctx(), q.hostID())
	})
}

func (s *Server) metrics(q *request, hosts []inventory.Host) (any, error) {
	params := q.r.URL.Query()
	if len(params["range"]) > 1 {
		return nil, errInput
	}
	now := time.Now()
	switch params.Get("range") {
	case "", "1h":
		return s.sampler.Aggregate(hosts, now), nil
	case "24h", "7d":
		return s.sampler.Rollup(hosts, now, params.Get("range") == "7d"), nil
	default:
		return nil, errInput
	}
}

func (s *Server) saveHost(q *request) (any, error) {
	in, err := decode[inventory.Input](q)
	if err != nil {
		return nil, err
	}
	var h inventory.Host
	err = s.exclusive("host:"+q.hostID(), func() error {
		var err error
		h, err = s.nodes.Save(q.ctx(), q.hostID(), in, q.actor())
		if err != nil {
			return err
		}
		s.sampler.Upsert(h)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.summary(h, q.session.Profile.CanOperate(h.ID)), nil
}
