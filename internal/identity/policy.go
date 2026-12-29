package identity

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"

	"portal/internal/store"
)

var (
	ErrMFAPolicy     = errors.New("MFA is mandatory under this platform policy")
	ErrAuthenticator = errors.New("a fresh authenticator code is required")
)

const policyKey = "access-policy.v1"

type MFAScope string

const (
	Optional       MFAScope = "optional"
	Administrators MFAScope = "admins"
	Privileged     MFAScope = "privileged"
	Everyone       MFAScope = "all"
)

type Policy struct {
	RequireMFA MFAScope `json:"requireMFA"`
	Revision   uint64   `json:"revision"`
}

func (p Policy) valid() bool {
	switch p.RequireMFA {
	case Optional, Administrators, Privileged, Everyone:
		return true
	}
	return false
}

func (p Policy) required(role Role) bool {
	switch p.RequireMFA {
	case Optional:
		return false
	case Administrators:
		return role == Admin
	case Privileged:
		return role == Admin || role == Operator
	default:
		return true
	}
}

func readPolicy(tx *store.Tx) (Policy, error) {
	if !tx.Has(store.Settings, policyKey) {
		return Policy{RequireMFA: Optional}, nil
	}
	p, err := store.Get[Policy](tx, store.Settings, policyKey)
	if err == nil && (!p.valid() || p.Revision == 0) {
		return Policy{}, store.ErrSchema
	}
	return p, err
}

func (s *Service) Policy(who Session) (Policy, error) {
	if who.Profile.Role != Admin || who.Profile.Restricted() || who.Context.Err() != nil {
		return Policy{}, ErrDenied
	}
	var policy Policy
	err := s.db.View(func(tx *store.Tx) error {
		a, err := s.latest(tx, who.Profile.ID, who.Profile.Revision)
		if err != nil {
			return err
		}
		if a.Role != Admin {
			return ErrDenied
		}
		policy, err = readPolicy(tx)
		return err
	})
	return policy, err
}

type FactorStatus struct {
	Required  bool `json:"required"`
	Remaining int  `json:"remaining"`
}

func (s *Service) Factors(who Session) (FactorStatus, error) {
	var status FactorStatus
	err := s.db.View(func(tx *store.Tx) error {
		a, err := s.latest(tx, who.Profile.ID, who.Profile.Revision)
		if err != nil {
			return err
		}
		policy, err := readPolicy(tx)
		if err != nil {
			return err
		}
		status = FactorStatus{Required: policy.required(a.Role), Remaining: len(a.Recovery)}
		return nil
	})
	return status, err
}

// When enrollment becomes mandatory, a password-only session immediately
// loses access, including open terminals. Also revoke restricted sessions
// when policy is loosened so they cannot silently become full sessions.
func (s *sessions) applyPolicy(p Policy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.byID {
		required := p.required(a.Profile.Role)
		if !a.Profile.MFA && a.Profile.MFARequired != required {
			s.remove(a)
		} else {
			a.Profile.MFARequired = required
		}
	}
}

// Managing the platform requirement and replacing recovery codes both use
// a fresh password and a live authenticator, even after a recent login.
// Recovery codes can never authorize either mutation.
func (s *Service) withAuthenticator(who Session, ip, password, code string, update func(*store.Tx, *account) error, after func()) error {
	if !who.Profile.MFA || who.Profile.Restricted() {
		return ErrDenied
	}
	a, err := s.checkPassword(who.User, password, ip)
	if err != nil {
		return err
	}
	s.commit.Lock()
	defer s.commit.Unlock()
	if a.ID != who.Profile.ID || a.Revision != who.Profile.Revision || who.Context.Err() != nil {
		return ErrExpired
	}
	err = s.db.Update(func(tx *store.Tx) error {
		cur, err := s.latest(tx, a.ID, a.Revision)
		if err != nil {
			return err
		}
		if !cur.MFA || cur.MustChange {
			return ErrDenied
		}
		step, ok := matchStep(cur.Secret, strings.TrimSpace(code), s.now(), cur.LastStep)
		if !ok {
			return ErrAuthenticator
		}
		cur.LastStep = step
		if err := update(tx, &cur); err != nil {
			return err
		}
		return tx.Put(store.Users, cur.ID, cur)
	})
	if errors.Is(err, ErrAuthenticator) {
		if auditErr := s.db.Audit(who.actor(ip), "auth.otp", "", "denied"); auditErr != nil {
			return auditErr
		}
	}
	if err == nil {
		s.success(a.Name, ip)
		after()
	}
	return err
}

func (s *Service) SetPolicy(who Session, ip, password, code string, next Policy) (Policy, error) {
	if who.Profile.Role != Admin {
		return Policy{}, ErrDenied
	}
	if !next.valid() {
		return Policy{}, ErrProfile
	}
	err := s.withAuthenticator(who, ip, password, code, func(tx *store.Tx, a *account) error {
		if a.Role != Admin {
			return ErrDenied
		}
		before, err := readPolicy(tx)
		if err != nil {
			return err
		}
		if before.Revision != next.Revision || before.RequireMFA == next.RequireMFA {
			return store.ErrConflict
		}
		next.Revision++
		if err := tx.Put(store.Settings, policyKey, next); err != nil {
			return err
		}
		return tx.Audit(who.actor(ip), "mfa.policy", string(before.RequireMFA)+" → "+string(next.RequireMFA), "ok")
	}, func() { s.sessions.applyPolicy(next) })
	if err != nil {
		return Policy{}, err
	}
	return next, nil
}

func (a *account) issueRecovery() []string {
	codes := make([]string, 8)
	a.Recovery = make([][32]byte, len(codes))
	for i := range codes {
		codes[i] = rand.Text()
		a.Recovery[i] = sha256.Sum256([]byte(codes[i]))
	}
	return codes
}

func (s *Service) ReplaceRecovery(who Session, ip, password, code string) ([]string, error) {
	var codes []string
	err := s.withAuthenticator(who, ip, password, code, func(tx *store.Tx, a *account) error {
		codes = a.issueRecovery()
		a.Revision++
		return tx.Audit(who.actor(ip), "mfa.recovery", a.Name, "ok")
	}, func() { s.sessions.invalidate(who.Profile.ID) })
	if err != nil {
		return nil, err
	}
	return codes, nil
}
