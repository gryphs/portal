package alerts

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"portal/internal/identity"
	"portal/internal/store"
)

const rulesKey = "alerts.rules.v1"

func key(id string) string { return "alerts.node.v1." + id }

type binding struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Revision uint64 `json:"revision"`
	Disabled bool   `json:"disabled"`
}

type state struct {
	history
	tracking
	degraded bool
}

type Service struct {
	db    *store.DB
	mu    sync.RWMutex
	rules Rules
	nodes map[string]*state
	now   func() time.Time
}

func New(db *store.DB) (*Service, error) {
	s := &Service{db: db, rules: defaults(), nodes: make(map[string]*state), now: func() time.Time { return time.Now().UTC() }}
	err := db.View(func(tx *store.Tx) error {
		if tx.Has(store.Settings, rulesKey) {
			r, err := store.Get[Rules](tx, store.Settings, rulesKey)
			if err != nil {
				return err
			}
			if !r.valid() || r.Revision == 0 {
				return store.ErrSchema
			}
			s.rules = r
		}
		nodes, err := store.All[binding](tx, store.Hosts)
		if err != nil {
			return err
		}
		for _, node := range nodes {
			if node.Disabled {
				continue
			}
			h := history{Revision: node.Revision}
			if k := key(node.ID); tx.Has(store.Settings, k) {
				data, err := store.Get[history](tx, store.Settings, k)
				if err != nil {
					return err
				}
				if data.Revision == node.Revision {
					if !data.validFor(node) {
						return store.ErrSchema
					}
					h = data
				}
			}
			s.nodes[node.ID] = &state{history: h}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (h history) validFor(node binding) bool {
	if len(h.Recent) > RetainedPerHost {
		return false
	}
	ok := func(item Incident) bool {
		return item.Host == node.ID && item.Revision == node.Revision && item.ID != ""
	}
	for _, a := range h.Active {
		if a != nil && (!ok(*a) || a.Resolved != nil) {
			return false
		}
	}
	for _, r := range h.Recent {
		if !ok(r) || r.Resolved == nil {
			return false
		}
	}
	return h.Silence == nil || h.Silence.Host == node.ID && h.Silence.Revision == node.Revision
}

func Purge(tx *store.Tx, id string) error {
	if k := key(id); tx.Has(store.Settings, k) {
		return tx.Delete(store.Settings, k)
	}
	return nil
}

func (s *Service) Bind(id string, revision uint64, disabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.nodes[id]; old != nil && old.Revision >= revision {
		return
	}
	if disabled {
		delete(s.nodes, id)
		return
	}
	s.nodes[id] = &state{history: history{Revision: revision}}
}
func (s *Service) Delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.nodes, id)
}

func verifyTarget(tx *store.Tx, id string, revision uint64) (binding, error) {
	node, err := store.Get[binding](tx, store.Hosts, id)
	if err != nil {
		return binding{}, err
	}
	if node.Revision != revision || node.Disabled {
		return binding{}, store.ErrConflict
	}
	return node, nil
}

// Save transitions, rather than every measurement. The incident record and
// audit events are committed together. A delayed result cannot re-create a
// deleted host's history or modify an edited target.
func (s *Service) Observe(o Observation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	node := s.nodes[o.Host]
	if node == nil || node.Revision != o.Revision {
		return nil
	}
	ev := evaluation{history: node.history, tracking: node.tracking}
	ev.observe(s.rules, o)
	if len(ev.changes) == 0 {
		node.tracking = ev.tracking
		return nil
	}
	err := s.db.Update(func(tx *store.Tx) error {
		host, err := verifyTarget(tx, o.Host, o.Revision)
		if err != nil {
			return err
		}
		if err := tx.Put(store.Settings, key(o.Host), ev.history); err != nil {
			return err
		}
		for _, e := range ev.changes {
			if err := tx.Audit(store.Actor{Name: "monitor"}, e.action, host.Name+" · "+e.kind, "ok"); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrNotFound) {
		return nil
	}
	node.degraded = err != nil
	if err == nil {
		node.history = ev.history
		node.tracking = ev.tracking
	}
	return err
}

type Summary struct {
	Open         int  `json:"open"`
	Pending      int  `json:"pending"`
	Muted        int  `json:"muted"`
	Acknowledged int  `json:"acknowledged"`
	Degraded     bool `json:"degraded"`
}
type Report struct {
	Summary
	Rules     Rules      `json:"rules"`
	At        time.Time  `json:"at"`
	Active    []Incident `json:"active"`
	Recent    []Incident `json:"recent"`
	Silences  []Silence  `json:"silences"`
	Truncated bool       `json:"truncated"`
}

func (s *Service) Report(scope identity.Access, id string, summaryOnly bool) Report {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := Report{At: s.now(), Rules: s.rules, Active: []Incident{}, Recent: []Incident{}, Silences: []Silence{}}
	var recent []*Incident
	redact := func(in Incident) Incident {
		if scope.Role == identity.Viewer {
			in.By = ""
		}
		return in
	}
	for host, node := range s.nodes {
		if id != "" && host != id || !scope.CanSee(host) {
			continue
		}
		out.Degraded = out.Degraded || node.degraded
		muted := node.Silence != nil && node.Silence.Until.After(out.At)
		if muted && !summaryOnly {
			record := *node.Silence
			if scope.Role == identity.Viewer {
				record.By = ""
			}
			out.Silences = append(out.Silences, record)
		}
		for _, item := range node.Active {
			if item == nil {
				continue
			}
			out.Open++
			switch {
			case item.Acknowledged != nil:
				out.Acknowledged++
			case muted && item.Kind != "blocked":
				out.Muted++
			default:
				out.Pending++
			}
			if !summaryOnly {
				out.Active = append(out.Active, redact(*item))
			}
		}
		if !summaryOnly {
			for i := range node.Recent {
				recent = append(recent, &node.Recent[i])
			}
		}
	}
	if !summaryOnly {
		slices.SortFunc(out.Active, func(a, b Incident) int { return b.At.Compare(a.At) })
		slices.SortFunc(out.Silences, func(a, b Silence) int { return a.Until.Compare(b.Until) })
		slices.SortFunc(recent, func(a, b *Incident) int { return b.Resolved.Compare(*a.Resolved) })
		out.Truncated = len(recent) > recentLimit
		for _, item := range recent[:min(len(recent), recentLimit)] {
			out.Recent = append(out.Recent, redact(*item))
		}
	}
	return out
}

func operator(ctx context.Context, tx *store.Tx, who identity.Session, admin bool, host string) error {
	if ctx.Err() != nil || who.Context.Err() != nil {
		return identity.ErrExpired
	}
	p, err := store.Get[identity.Profile](tx, store.Users, who.Profile.ID)
	if err != nil {
		return err
	}
	if p.Revision != who.Profile.Revision || p.Disabled {
		return identity.ErrExpired
	}
	if p.MustChange || who.Profile.Restricted() || admin && p.Role != identity.Admin || host != "" && !p.CanOperate(host) {
		return identity.ErrDenied
	}
	return nil
}

func (s *Service) SetRules(ctx context.Context, who identity.Session, ip string, input Rules) (Rules, error) {
	if !input.valid() {
		return Rules{}, ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if input.Revision != s.rules.Revision {
		return Rules{}, store.ErrConflict
	}
	input.Revision++
	err := s.db.Update(func(tx *store.Tx) error {
		if err := operator(ctx, tx, who, true, ""); err != nil {
			return err
		}
		if err := tx.Put(store.Settings, rulesKey, input); err != nil {
			return err
		}
		detail := fmt.Sprintf("CPU %d%% · RAM %d%% · / %d%% · %d × · offline %d ×", input.CPU, input.Memory, input.Disk, input.Consecutive, input.Offline)
		return tx.Audit(store.Actor{Name: who.User, IP: ip}, "alert.rules", detail, "ok")
	})
	if err != nil {
		return Rules{}, err
	}
	for _, node := range s.nodes {
		node.tracking = tracking{}
	}
	s.rules = input
	return input, nil
}

type Target struct {
	Host     string
	Revision uint64
}

func (s *Service) edit(ctx context.Context, who identity.Session, ip string, target Target, admin bool, update func(*history) (string, string, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.nodes[target.Host]
	if current == nil || current.Revision != target.Revision {
		return store.ErrConflict
	}
	next := current.history
	err := s.db.Update(func(tx *store.Tx) error {
		if err := operator(ctx, tx, who, admin, target.Host); err != nil {
			return err
		}
		node, err := verifyTarget(tx, target.Host, target.Revision)
		if err != nil {
			return err
		}
		action, detail, err := update(&next)
		if err != nil {
			return err
		}
		if err := tx.Put(store.Settings, key(node.ID), next); err != nil {
			return err
		}
		return tx.Audit(store.Actor{Name: who.User, IP: ip}, action, node.Name+" · "+detail, "ok")
	})
	if err == nil {
		current.history = next
	}
	return err
}

func (s *Service) Acknowledge(ctx context.Context, who identity.Session, ip string, target Target, id string) error {
	return s.edit(ctx, who, ip, target, false, func(h *history) (string, string, error) {
		for i, item := range h.Active {
			if item == nil || item.ID != id {
				continue
			}
			if item.Acknowledged != nil {
				return "", "", store.ErrConflict
			}
			now := s.now()
			record := *item
			record.Acknowledged = &now
			record.By = who.User
			h.Active[i] = &record
			return "alert.acknowledge", record.Kind, nil
		}
		return "", "", store.ErrNotFound
	})
}

func (s *Service) Silence(ctx context.Context, who identity.Session, ip string, target Target, previous string, minutes int) error {
	if !slices.Contains([]int{0, 30, 120, 480, 1440}, minutes) {
		return ErrInvalid
	}
	return s.edit(ctx, who, ip, target, true, func(h *history) (string, string, error) {
		now := s.now()
		existing := ""
		if h.Silence != nil && h.Silence.Until.After(now) {
			existing = h.Silence.ID
		}
		if previous != existing {
			return "", "", store.ErrConflict
		}
		if minutes == 0 {
			if existing == "" {
				return "", "", store.ErrConflict
			}
			h.Silence = nil
			return "alert.unmute", "resume", nil
		}
		until := now.Add(time.Duration(minutes) * time.Minute)
		h.Silence = &Silence{ID: rand.Text(), Host: target.Host, Revision: target.Revision, Until: until, By: who.User}
		return "alert.mute", until.Format(time.RFC3339), nil
	})
}
