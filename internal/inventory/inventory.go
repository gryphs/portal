// Package inventory binds node metadata, a pinned endpoint, and an encrypted
// credential. Only the SSH transport can read stored credentials.
package inventory

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"portal/internal/alerts"
	"portal/internal/identity"
	"portal/internal/linux"
	"portal/internal/remote"
	"portal/internal/store"
	"portal/internal/telemetry"
)

var (
	ErrDetails   = errors.New("invalid host details")
	ErrRebind    = errors.New("target changes require newly supplied credentials")
	ErrDisabled  = errors.New("host is suspended")
	ErrDuplicate = errors.New("host name or endpoint already registered")
	ErrMaxHosts  = errors.New("inventory limit reached")
)

const MaxHosts = 1000

type Details struct {
	Name     string   `json:"name"`
	Group    string   `json:"group"`
	Tags     []string `json:"tags"`
	Note     string   `json:"note"`
	Disabled bool     `json:"disabled"`
}

type Host struct {
	ID string `json:"id"`
	Details
	remote.Endpoint
	Fingerprint       string          `json:"fingerprint"`
	Mode              string          `json:"mode"`
	LoginKey          *remote.KeyInfo `json:"loginKey,omitempty"`
	Created           time.Time       `json:"created"`
	Updated           time.Time       `json:"updated"`
	CredentialChanged time.Time       `json:"credentialChanged"`
	Revision          uint64          `json:"revision"`
}

type Input struct {
	Details
	remote.Endpoint
	Fingerprint string             `json:"fingerprint"`
	Credential  *remote.Credential `json:"credential,omitempty"`
	Revision    uint64             `json:"revision"`
}

type Service struct {
	db     *store.DB
	dialer remote.Dialer
	gate   chan struct{}
	pool   *remote.Pool
}

type source struct{ db *store.DB }

func (s source) Target(id string) (remote.Target, error) {
	h, err := store.Read[Host](s.db, store.Hosts, id)
	if err != nil {
		return remote.Target{}, err
	}
	if h.Disabled {
		return remote.Target{}, ErrDisabled
	}
	return remote.Target{Endpoint: h.Endpoint, Pin: h.Fingerprint, Revision: h.Revision}, nil
}

func (s source) Credential(id string, revision uint64) (remote.Credential, error) {
	var cred remote.Credential
	err := s.db.View(func(tx *store.Tx) error {
		h, err := store.Get[Host](tx, store.Hosts, id)
		if err != nil {
			return err
		}
		if h.Revision != revision || h.Disabled {
			return store.ErrConflict
		}
		cred, err = store.Get[remote.Credential](tx, store.Credentials, id)
		return err
	})
	return cred, err
}

func New(db *store.DB, policy remote.Policy) *Service {
	dialer := remote.Dialer{Policy: policy}
	return &Service{db: db, dialer: dialer, gate: make(chan struct{}, 4), pool: remote.NewPool(dialer, source{db})}
}

func (s *Service) List(scope identity.Access) ([]Host, error) {
	all, err := store.List[Host](s.db, store.Hosts)
	if err != nil {
		return nil, err
	}
	out := make([]Host, 0, len(all))
	for _, host := range all {
		if scope.CanSee(host.ID) {
			out = append(out, host.ForAccess(scope))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ForAccess projects inventory metadata after authorization. User key
// fingerprints can correlate remote login identities across environments.
func (h Host) ForAccess(scope identity.Access) Host {
	if scope.Role != identity.Admin {
		h.LoginKey = nil
	}
	if !scope.CanOperate(h.ID) {
		h.Note = ""
	}
	return h
}

func (s *Service) Host(id string) (Host, error) {
	return store.Read[Host](s.db, store.Hosts, id)
}

func (s *Service) Probe(ctx context.Context, ep remote.Endpoint, actor store.Actor) (remote.KeyInfo, error) {
	ep, err := ep.Normalize()
	if err != nil {
		return remote.KeyInfo{}, err
	}
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	default:
		return remote.KeyInfo{}, remote.ErrBusy
	}
	info, err := s.dialer.Probe(ctx, ep)
	result := "ok"
	if err != nil {
		result = "failed"
	}
	if logErr := s.db.Audit(actor, "host.probe", ep.Network(), result); logErr != nil {
		return remote.KeyInfo{}, logErr
	}
	return info, err
}

func validText(v string, max int) bool {
	if !utf8.ValidString(v) || utf8.RuneCountInString(v) > max {
		return false
	}
	for _, c := range v {
		if unicode.IsControl(c) || unicode.Is(unicode.Bidi_Control, c) {
			return false
		}
	}
	return true
}
func (d *Details) normalize() error {
	d.Name = strings.TrimSpace(d.Name)
	d.Group = strings.TrimSpace(d.Group)
	d.Note = strings.TrimSpace(d.Note)
	if d.Name == "" || !validText(d.Name, 64) || !validText(d.Group, 40) || !validText(d.Note, 300) || len(d.Tags) > 12 {
		return ErrDetails
	}
	d.Tags = append([]string{}, d.Tags...)
	for i, t := range d.Tags {
		t = strings.TrimSpace(t)
		if t == "" || !validText(t, 32) {
			return ErrDetails
		}
		d.Tags[i] = t
	}
	slices.Sort(d.Tags)
	d.Tags = slices.Compact(d.Tags)
	return nil
}

func (s *Service) check(ctx context.Context, h Host, cred remote.Credential) (*remote.KeyInfo, error) {
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	default:
		return nil, remote.ErrBusy
	}
	conn, err := s.dialer.Dial(ctx, h.Endpoint, h.Fingerprint, cred)
	if err != nil {
		return nil, err
	}
	conn.Close()
	return conn.LoginKey, nil
}

// Save never tests a stored password against a changed endpoint. Failed
// rotation leaves the old profile and credential intact. The compare-and-swap
// is repeated after the network round trip to avoid lost updates.
func (s *Service) Save(ctx context.Context, id string, in Input, actor store.Actor) (Host, error) {
	if err := in.Details.normalize(); err != nil {
		return Host{}, err
	}
	ep, err := in.Endpoint.Normalize()
	if err != nil {
		return Host{}, err
	}
	now := time.Now().UTC()
	h := Host{ID: id, Endpoint: ep, Details: in.Details, Fingerprint: in.Fingerprint, Updated: now}
	action := "host.create"
	if id == "" {
		if in.Revision != 0 {
			return Host{}, store.ErrConflict
		}
		if in.Credential == nil {
			return Host{}, remote.ErrCredential
		}
		h.ID = rand.Text()
		h.Created = now
		h.Revision = 1
	} else {
		old, err := s.Host(id)
		if err != nil {
			return Host{}, err
		}
		if old.Revision != in.Revision {
			return Host{}, store.ErrConflict
		}
		if (old.Endpoint != ep || old.Fingerprint != in.Fingerprint) && in.Credential == nil {
			return Host{}, ErrRebind
		}
		h.Mode = old.Mode
		h.LoginKey = old.LoginKey
		h.Created = old.Created
		h.Revision = old.Revision + 1
		h.CredentialChanged = old.CredentialChanged
		action = "host.update"
		if in.Credential != nil {
			action = "host.rotate"
		}
	}
	if in.Credential != nil {
		key, err := s.check(ctx, h, *in.Credential)
		if err != nil {
			if auditErr := s.db.Audit(actor, action, ep.Network(), "failed"); auditErr != nil {
				return Host{}, auditErr
			}
			return Host{}, err
		}
		h.Mode = in.Credential.Mode
		h.LoginKey = key
		h.CredentialChanged = now
	}
	err = s.db.Update(func(tx *store.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if id != "" {
			current, err := store.Get[Host](tx, store.Hosts, id)
			if err != nil {
				return err
			}
			if current.Revision != in.Revision {
				return store.ErrConflict
			}
		} else if tx.Has(store.Hosts, h.ID) {
			return store.ErrConflict
		}
		all, err := store.All[Host](tx, store.Hosts)
		if err != nil {
			return err
		}
		if id == "" && len(all) >= MaxHosts {
			return ErrMaxHosts
		}
		for _, other := range all {
			if other.ID != h.ID && (strings.EqualFold(other.Name, h.Name) || other.Endpoint == h.Endpoint) {
				return ErrDuplicate
			}
		}
		if in.Credential != nil {
			if err := tx.Put(store.Credentials, h.ID, *in.Credential); err != nil {
				return err
			}
		}
		if id != "" {
			if err := alerts.Purge(tx, id); err != nil {
				return err
			}
			if err := telemetry.Purge(tx, id); err != nil {
				return err
			}
		}
		if err := tx.Put(store.Hosts, h.ID, h); err != nil {
			return err
		}
		return tx.Audit(actor, action, h.Name+" · "+ep.Network(), "ok")
	})
	if err != nil {
		return Host{}, err
	}
	s.pool.Invalidate(h.ID)
	return h, nil
}

func (s *Service) Delete(ctx context.Context, id string, revision uint64, actor store.Actor) error {
	err := s.db.Update(func(tx *store.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		current, err := store.Get[Host](tx, store.Hosts, id)
		if err != nil {
			return err
		}
		if revision != current.Revision {
			return store.ErrConflict
		}
		if err := tx.Delete(store.Credentials, id); err != nil {
			return err
		}
		if err := tx.Delete(store.Hosts, id); err != nil {
			return err
		}
		if err := alerts.Purge(tx, id); err != nil {
			return err
		}
		if err := telemetry.Purge(tx, id); err != nil {
			return err
		}
		if err := identity.ForgetHost(tx, id); err != nil {
			return err
		}
		return tx.Audit(actor, "host.delete", current.Name+" · "+current.Network(), "ok")
	})
	if err == nil {
		s.pool.Invalidate(id)
	}
	return err
}

func (s *Service) Tools(ctx context.Context, id string, revision uint64, change linux.Change, work remote.Work) error {
	return s.pool.Tools(ctx, id, revision, change, work)
}

func (s *Service) Terminal(ctx context.Context, id string, revision uint64, work remote.TerminalWork) error {
	return s.pool.Terminal(ctx, id, revision, work)
}

func (s *Service) Close() { s.pool.Close() }
func (s *Service) Sweep() { s.pool.Sweep() }
