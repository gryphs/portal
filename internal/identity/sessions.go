package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"slices"
	"sort"
	"sync"
	"time"
)

const (
	IdleTimeout        = 30 * time.Minute
	AbsoluteTimeout    = 12 * time.Hour
	ProofTimeout       = 10 * time.Minute
	EnrollmentTimeout  = 5 * time.Minute
	MaxSessionsPerUser = 8
)

type Device struct {
	ID         string    `json:"id"`
	IP         string    `json:"ip"`
	Client     string    `json:"client"`
	User       string    `json:"user"`
	Created    time.Time `json:"created"`
	LastActive time.Time `json:"lastActive"`
}

// Session is a snapshot. Revocation cancels Context, including all SSH
// sessions derived from it. The browser cookie is only returned at login.
type Session struct {
	Device
	Profile    Profile         `json:"profile"`
	CSRF       string          `json:"csrf"`
	VerifiedAt time.Time       `json:"verifiedAt"`
	Context    context.Context `json:"-"`
}

func (s Session) Fresh(now time.Time) bool {
	return now.Before(s.VerifiedAt.Add(ProofTimeout))
}

func (s Session) ValidCSRF(token string) bool {
	return s.CSRF != "" && subtle.ConstantTimeCompare([]byte(s.CSRF), []byte(token)) == 1
}

func (s Session) HardLimit() time.Time {
	limit := s.Created.Add(AbsoluteTimeout)
	if e := s.Profile.ExpiresAt; !e.IsZero() && e.Before(limit) {
		return e
	}
	return limit
}

func (s Session) Deadline() time.Time {
	idle, hard := s.LastActive.Add(IdleTimeout), s.HardLimit()
	if idle.Before(hard) {
		return idle
	}
	return hard
}

type activeSession struct {
	Session
	cancel       context.CancelFunc
	expiry       *time.Timer
	digest       [32]byte
	pending      string
	pendingUntil time.Time
}

type sessions struct {
	mu       sync.Mutex
	byDigest map[[32]byte]*activeSession
	byID     map[string]*activeSession
	closed   bool
	now      func() time.Time
}

func newSessions(now func() time.Time) *sessions {
	return &sessions{now: now, byDigest: map[[32]byte]*activeSession{}, byID: map[string]*activeSession{}}
}

func (s *sessions) remove(a *activeSession) {
	delete(s.byDigest, a.digest)
	delete(s.byID, a.ID)
	a.pending = ""
	a.expiry.Stop()
	a.cancel()
}

func cloneSession(a *activeSession) Session {
	out := a.Session
	out.Profile.Hosts = slices.Clone(out.Profile.Hosts)
	return out
}

func (s *sessions) create(p Profile, ip, client string, now time.Time) (Session, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || p.Disabled || p.Expired(now) {
		return Session{}, "", ErrExpired
	}
	var oldest *activeSession
	count := 0
	for _, a := range s.byID {
		if a.Profile.ID == p.ID {
			count++
			if oldest == nil || a.Created.Before(oldest.Created) {
				oldest = a
			}
		}
	}
	if count >= MaxSessionsPerUser {
		s.remove(oldest)
	}
	ctx, cancel := context.WithCancel(context.Background())
	token := rand.Text() + rand.Text()
	a := &activeSession{
		Session: Session{
			Device:  Device{ID: rand.Text(), Created: now, LastActive: now, User: p.Name, IP: ip, Client: client},
			Profile: p, CSRF: rand.Text() + rand.Text(), VerifiedAt: now, Context: ctx,
		},
		cancel: cancel, digest: sha256.Sum256([]byte(token)),
	}
	s.byDigest[a.digest] = a
	s.byID[a.ID] = a
	// Cancel live SSH, transfers and resume windows even if no further
	// HTTP request is made. Touch only moves LastActive. If it moved,
	// the old timer rechecks under the lock and reschedules itself.
	a.expiry = time.AfterFunc(a.Deadline().Sub(now), func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		t := s.now()
		if s.byID[a.ID] == a && s.valid(a, t) {
			a.expiry.Reset(a.Deadline().Sub(t))
		}
	})
	return cloneSession(a), token, nil
}

func (s *sessions) valid(a *activeSession, now time.Time) bool {
	if a == nil {
		return false
	}
	if !now.Before(a.Deadline()) {
		s.remove(a)
		return false
	}
	if !now.Before(a.pendingUntil) {
		a.pending = ""
	}
	return true
}

func (s *Service) Lookup(token string) (Session, error) {
	t := s.sessions
	t.mu.Lock()
	defer t.mu.Unlock()
	a := t.byDigest[sha256.Sum256([]byte(token))]
	if !t.valid(a, s.now()) {
		return Session{}, ErrExpired
	}
	return cloneSession(a), nil
}

func (s *Service) Touch(id string) error {
	t := s.sessions
	t.mu.Lock()
	defer t.mu.Unlock()
	now := s.now()
	a := t.byID[id]
	if !t.valid(a, now) {
		return ErrExpired
	}
	a.LastActive = now
	return nil
}

func (s *Service) Sweep() {
	t := s.sessions
	t.mu.Lock()
	defer t.mu.Unlock()
	now := s.now()
	for _, a := range t.byID {
		t.valid(a, now)
	}
}

func (s *Service) Close() {
	t := s.sessions
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	for _, a := range t.byID {
		t.remove(a)
	}
}

func (s *Service) Devices(who Session, all bool) []Device {
	t := s.sessions
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]Device, 0)
	now := s.now()
	for _, a := range t.byID {
		if t.valid(a, now) && (a.Profile.ID == who.Profile.ID || (all && who.Profile.Role == Admin && !who.Profile.Restricted())) {
			out = append(out, a.Device)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastActive.After(out[j].LastActive) })
	return out
}

func (s *Service) Revoke(who Session, id, ip string) error {
	target, err := s.revoke(who, id)
	if err != nil {
		return err
	}
	action := "session.revoke"
	if who.ID == id {
		action = "session.logout"
	}
	return s.db.Audit(who.actor(ip), action, target, "ok")
}

func (s *Service) revoke(who Session, id string) (string, error) {
	t := s.sessions
	t.mu.Lock()
	defer t.mu.Unlock()
	now := s.now()
	current := t.byID[who.ID]
	if !t.valid(current, now) {
		return "", ErrExpired
	}
	other := t.byID[id]
	if !t.valid(other, now) {
		return "", ErrExpired
	}
	if current.Profile.ID != other.Profile.ID {
		if current.Profile.Role != Admin || current.Profile.Restricted() {
			return "", ErrDenied
		}
		if !current.Fresh(now) {
			return "", ErrProof
		}
	}
	t.remove(other)
	return other.User, nil
}

func (s *sessions) invalidate(userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.byID {
		if a.Profile.ID == userID {
			s.remove(a)
		}
	}
}
