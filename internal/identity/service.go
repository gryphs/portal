package identity

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"image/png"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pquerna/otp/totp"

	"portal/internal/store"
)

type Service struct {
	db       *store.DB
	now      func() time.Time
	sessions *sessions
	gate     chan struct{}
	attempts limiter
	dummy    hash
	// Serialize the final credential check with account changes and session
	// invalidation. The expensive password derivation runs outside this lock.
	commit sync.Mutex
}

func New(db *store.DB) *Service {
	dummy := hash{Version: 1, Salt: make([]byte, 16), Digest: make([]byte, 32)}
	rand.Read(dummy.Salt)
	rand.Read(dummy.Digest)
	s := &Service{db: db, now: func() time.Time { return time.Now().UTC() },
		gate: make(chan struct{}, 2), dummy: dummy, attempts: limiter{keys: map[string]attempt{}}}
	s.sessions = newSessions(func() time.Time { return s.now() })
	return s
}

type attempt struct {
	end   time.Time
	count int
}
type limiter struct {
	mu   sync.Mutex
	keys map[string]attempt
}

func (l *limiter) allow(now time.Time, key string, max int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, known := l.keys[key]
	if !known && len(l.keys) >= 4096 {
		for k, v := range l.keys {
			if !now.Before(v.end) {
				delete(l.keys, k)
			}
		}
		if len(l.keys) >= 4096 {
			return false
		}
	}
	if !now.Before(b.end) {
		b = attempt{end: now.Add(5 * time.Minute)}
	}
	if b.count >= max {
		return false
	}
	b.count++
	l.keys[key] = b
	return true
}
func (l *limiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.keys, key)
}

func (s Session) actor(ip string) store.Actor { return store.Actor{Name: s.User, IP: ip} }

func (s *Service) acquire() bool {
	select {
	case s.gate <- struct{}{}:
		return true
	default:
		return false
	}
}
func (s *Service) release() { <-s.gate }

func (s *Service) checkPassword(name, password, ip string) (account, error) {
	now := s.now()
	if !s.attempts.allow(now, "ip:"+ip, 24) {
		return account{}, ErrBusy
	}
	name, err := ParseName(name)
	if err != nil || len(password) > 512 {
		return account{}, ErrAuth
	}
	if !s.attempts.allow(now, "account:"+name, 12) || !s.acquire() {
		return account{}, ErrBusy
	}
	defer s.release()
	var a account
	err = s.db.View(func(tx *store.Tx) error {
		var err error
		a, err = getByName(tx, name)
		return err
	})
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return account{}, err
	}
	h := a.Password
	if err != nil {
		h = s.dummy
	}
	if !h.verify(password) || a.Disabled || a.Expired(s.now()) || err != nil {
		actor := store.Actor{Name: a.Name, IP: ip}
		if actor.Name == "" {
			actor.Name = "unknown"
		}
		if err := s.db.Audit(actor, "auth.password", "", "denied"); err != nil {
			return account{}, err
		}
		return account{}, ErrAuth
	}
	return a, nil
}

func (s *Service) success(name, ip string) {
	s.attempts.reset("account:" + name)
	s.attempts.reset("ip:" + ip)
}

func (s *Service) latest(tx *store.Tx, id string, revision uint64) (account, error) {
	a, err := store.Get[account](tx, store.Users, id)
	if errors.Is(err, store.ErrNotFound) {
		return account{}, ErrExpired
	}
	if err != nil {
		return account{}, err
	}
	if a.Disabled || a.Expired(s.now()) || a.Revision != revision {
		return account{}, ErrExpired
	}
	return a, nil
}

// authenticate requires the previously verified password hash to still be
// current when the one-time factor is consumed.
func (s *Service) authenticate(a account, code, ip, action string) (Profile, error) {
	actor := store.Actor{Name: a.Name, IP: ip}
	now := s.now()
	var p Profile
	err := s.db.Update(func(tx *store.Tx) error {
		current, err := s.latest(tx, a.ID, a.Revision)
		if err != nil {
			return err
		}
		recovery, err := current.consume(code, now)
		if err != nil {
			return err
		}
		if action == "session.login" {
			current.LastLogin = &now
		}
		policy, err := readPolicy(tx)
		if err != nil {
			return err
		}
		p = current.Profile
		p.MFARequired = policy.required(current.Role)
		if err := tx.Put(store.Users, p.ID, current); err != nil {
			return err
		}
		if recovery {
			if err := tx.Audit(actor, "auth.recovery", "", "ok"); err != nil {
				return err
			}
		}
		return tx.Audit(actor, action, "", "ok")
	})
	if errors.Is(err, ErrAuth) {
		if auditErr := s.db.Audit(actor, "auth.otp", "", "denied"); auditErr != nil {
			return Profile{}, auditErr
		}
	}
	if err == nil {
		s.success(a.Name, ip)
	}
	return p, err
}

func (s *Service) Login(name, password, code, ip, client string) (Session, string, error) {
	a, err := s.checkPassword(name, password, ip)
	if err != nil {
		return Session{}, "", err
	}
	s.commit.Lock()
	defer s.commit.Unlock()
	p, err := s.authenticate(a, code, ip, "session.login")
	if errors.Is(err, ErrExpired) {
		return Session{}, "", ErrAuth
	}
	if err != nil {
		return Session{}, "", err
	}
	client = strings.ToValidUTF8(client[:min(len(client), 300)], "")
	return s.sessions.create(p, ip, client, s.now())
}

func (s *Service) Reauthenticate(who Session, password, code, ip string) error {
	a, err := s.checkPassword(who.User, password, ip)
	if err != nil {
		return err
	}
	s.commit.Lock()
	defer s.commit.Unlock()
	if who.Context.Err() != nil || a.ID != who.Profile.ID {
		return ErrExpired
	}
	if _, err := s.authenticate(a, code, ip, "session.verify"); err != nil {
		return err
	}
	t := s.sessions
	t.mu.Lock()
	defer t.mu.Unlock()
	current := t.byID[who.ID]
	now := s.now()
	if !t.valid(current, now) {
		return ErrExpired
	}
	current.VerifiedAt = now
	current.LastActive = now
	return nil
}

// requireVerified checks current grants and security policy in the same
// transaction as the mutation.
func (s *Service) requireVerified(tx *store.Tx, who Session, adminOnly bool) error {
	now := s.now()
	if who.Context.Err() != nil || !now.Before(who.HardLimit()) {
		return ErrExpired
	}
	a, err := s.latest(tx, who.Profile.ID, who.Profile.Revision)
	if err != nil {
		return err
	}
	policy, err := readPolicy(tx)
	if err != nil {
		return err
	}
	if (adminOnly && a.Role != Admin) || a.MustChange || (policy.required(a.Role) && !a.MFA) {
		return ErrDenied
	}
	if !who.Fresh(now) {
		return ErrProof
	}
	return nil
}

func (s *Service) Accounts(who Session) ([]Profile, error) {
	if who.Profile.Role != Admin || who.Profile.Restricted() || who.Context.Err() != nil {
		return nil, ErrDenied
	}
	var out []Profile
	err := s.db.View(func(tx *store.Tx) error {
		policy, err := readPolicy(tx)
		if err != nil {
			return err
		}
		accounts, err := store.All[account](tx, store.Users)
		if err != nil {
			return err
		}
		out = make([]Profile, len(accounts))
		for i, a := range accounts {
			out[i] = a.Profile
			out[i].MFARequired = policy.required(a.Role)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Service) Create(who Session, ip, name, password string, access Access) (Profile, error) {
	if who.Profile.Role != Admin || who.Profile.Restricted() {
		return Profile{}, ErrDenied
	}
	if !s.acquire() {
		return Profile{}, ErrBusy
	}
	defer s.release()
	pass, err := makeHash(password)
	if err != nil {
		return Profile{}, err
	}
	var p Profile
	err = s.db.Update(func(tx *store.Tx) error {
		if err := s.requireVerified(tx, who, true); err != nil {
			return err
		}
		var err error
		p, err = add(tx, name, pass, access, true, who.actor(ip), s.now())
		return err
	})
	return p, err
}

// Edit changes privileges, disables an account, or deletes it (nil access).
func (s *Service) Edit(who Session, ip, id string, revision uint64, access *AccessChange) error {
	if id == who.Profile.ID {
		return ErrSelf
	}
	s.commit.Lock()
	defer s.commit.Unlock()
	err := s.db.Update(func(tx *store.Tx) error {
		if err := s.requireVerified(tx, who, true); err != nil {
			return err
		}
		a, err := store.Get[account](tx, store.Users, id)
		if err != nil {
			return err
		}
		if a.Revision != revision {
			return store.ErrConflict
		}
		action := "user.delete"
		if access == nil {
			for _, key := range []string{layoutsKey(id), snippetsKey(id)} {
				if !tx.Has(store.Settings, key) {
					continue
				}
				if err := tx.Delete(store.Settings, key); err != nil {
					return err
				}
			}
			if err := tx.Delete(store.Users, id); err != nil {
				return err
			}
		} else {
			if access.ClearExpiry != (!a.ExpiresAt.IsZero() && access.ExpiresAt.IsZero()) {
				return ErrExpiry
			}
			if err := access.normalize(tx, s.now(), a.ExpiresAt); err != nil {
				return err
			}
			if !access.ExpiresAt.Equal(a.ExpiresAt) {
				if err := access.auditExpiry(tx, who.actor(ip), a.Name); err != nil {
					return err
				}
			}
			a.Access = access.Access
			a.Revision++
			if err := tx.Put(store.Users, id, a); err != nil {
				return err
			}
			action = "user.access"
			if access.Disabled {
				action = "user.disable"
			}
		}
		return tx.Audit(who.actor(ip), action, a.Name, "ok")
	})
	if err == nil {
		s.sessions.invalidate(id)
	}
	return err
}

// Rename updates the login name of the caller or, for an administrator,
// another account. The ID remains the key for all account-owned data.
func (s *Service) Rename(who Session, ip, id string, revision uint64, name string) error {
	name, err := ParseName(name)
	if err != nil {
		return err
	}
	s.commit.Lock()
	defer s.commit.Unlock()
	err = s.db.Update(func(tx *store.Tx) error {
		if err := s.requireVerified(tx, who, id != who.Profile.ID); err != nil {
			return err
		}
		a, err := store.Get[account](tx, store.Users, id)
		if err != nil {
			return err
		}
		if a.Revision != revision {
			return store.ErrConflict
		}
		if name == a.Name {
			return ErrNameSame
		}
		if _, err := getByName(tx, name); err == nil {
			return ErrNameTaken
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		target := a.Name + " → " + name + " · " + a.ID
		a.Name = name
		a.Revision++
		if err := tx.Put(store.Users, id, a); err != nil {
			return err
		}
		return tx.Audit(who.actor(ip), "user.rename", target, "ok")
	})
	if err == nil {
		s.sessions.invalidate(id)
	}
	return err
}

func (s *Service) ChangePassword(who Session, ip, oldPassword, newPassword string) error {
	if oldPassword == newPassword {
		return ErrPassword
	}
	a, err := s.checkPassword(who.User, oldPassword, ip)
	if err != nil {
		return err
	}
	if who.Profile.ID != a.ID || who.Context.Err() != nil {
		return ErrExpired
	}
	if !s.acquire() {
		return ErrBusy
	}
	defer s.release()
	h, err := makeHash(newPassword)
	if err != nil {
		return err
	}
	s.commit.Lock()
	defer s.commit.Unlock()
	err = s.db.Update(func(tx *store.Tx) error {
		if who.Context.Err() != nil {
			return ErrExpired
		}
		cur, err := s.latest(tx, a.ID, a.Revision)
		if err != nil {
			return err
		}
		cur.Password = h
		cur.MustChange = false
		cur.Revision++
		if err := tx.Put(store.Users, a.ID, cur); err != nil {
			return err
		}
		return tx.Audit(who.actor(ip), "user.password", a.Name, "ok")
	})
	if err == nil {
		s.success(a.Name, ip)
		s.sessions.invalidate(a.ID)
	}
	return err
}

type Enrollment struct {
	Secret  string    `json:"secret"`
	QR      string    `json:"qr"`
	Expires time.Time `json:"expires"`
}

func (s *Service) BeginMFA(who Session, ip, password string) (Enrollment, error) {
	if who.Profile.MustChange || who.Profile.MFA {
		return Enrollment{}, ErrDenied
	}
	a, err := s.checkPassword(who.User, password, ip)
	if err != nil {
		return Enrollment{}, err
	}
	if a.ID != who.Profile.ID || a.MFA {
		return Enrollment{}, ErrExpired
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "Portal", AccountName: a.Name})
	if err != nil {
		return Enrollment{}, err
	}
	img, err := key.Image(256, 256)
	if err != nil {
		return Enrollment{}, err
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return Enrollment{}, err
	}
	s.commit.Lock()
	defer s.commit.Unlock()
	t := s.sessions
	t.mu.Lock()
	defer t.mu.Unlock()
	cur := t.byID[who.ID]
	now := s.now()
	if !t.valid(cur, now) {
		return Enrollment{}, ErrExpired
	}
	cur.pending = key.Secret()
	cur.pendingUntil = now.Add(EnrollmentTimeout)
	return Enrollment{Secret: cur.pending, QR: "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()), Expires: cur.pendingUntil}, nil
}

func (s *Service) FinishMFA(who Session, ip, code string) ([]string, error) {
	s.commit.Lock()
	defer s.commit.Unlock()
	now := s.now()
	t := s.sessions
	t.mu.Lock()
	cur := t.byID[who.ID]
	if !t.valid(cur, now) {
		t.mu.Unlock()
		return nil, ErrExpired
	}
	secret := cur.pending
	t.mu.Unlock()
	if !s.attempts.allow(now, "enroll:"+who.ID, 8) {
		return nil, ErrBusy
	}
	step, ok := matchStep(secret, strings.TrimSpace(code), now, 0)
	if !ok {
		return nil, ErrEnrollment
	}
	var codes []string
	err := s.db.Update(func(tx *store.Tx) error {
		a, err := s.latest(tx, who.Profile.ID, who.Profile.Revision)
		if err != nil {
			return err
		}
		if a.MFA || a.MustChange {
			return ErrDenied
		}
		a.MFA = true
		a.Secret = secret
		a.LastStep = step
		a.Revision++
		codes = a.issueRecovery()
		if err := tx.Put(store.Users, a.ID, a); err != nil {
			return err
		}
		return tx.Audit(who.actor(ip), "mfa.enable", a.Name, "ok")
	})
	if err != nil {
		return nil, err
	}
	s.success(who.User, ip)
	s.sessions.invalidate(who.Profile.ID)
	return codes, nil
}

func (s *Service) DisableMFA(who Session, ip, password, code string) error {
	a, err := s.checkPassword(who.User, password, ip)
	if err != nil {
		return err
	}
	s.commit.Lock()
	defer s.commit.Unlock()
	if who.Context.Err() != nil || who.Profile.ID != a.ID || !a.MFA {
		return ErrExpired
	}
	err = s.db.Update(func(tx *store.Tx) error {
		cur, err := s.latest(tx, a.ID, a.Revision)
		if err != nil {
			return err
		}
		policy, err := readPolicy(tx)
		if err != nil {
			return err
		}
		if policy.required(cur.Role) {
			return ErrMFAPolicy
		}
		if _, err := cur.consume(code, s.now()); err != nil {
			return err
		}
		cur.clearMFA()
		cur.Revision++
		if err := tx.Put(store.Users, cur.ID, cur); err != nil {
			return err
		}
		return tx.Audit(who.actor(ip), "mfa.disable", a.Name, "ok")
	})
	if err == nil {
		s.success(a.Name, ip)
		s.sessions.invalidate(a.ID)
	}
	return err
}
