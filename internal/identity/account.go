// Package identity owns platform accounts. It never authenticates against a
// managed node or exposes a stored factor in its public account type.
package identity

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pquerna/otp/hotp"
	"golang.org/x/crypto/argon2"

	"portal/internal/store"
)

var (
	ErrDenied     = errors.New("access denied")
	ErrAuth       = errors.New("invalid credentials")
	ErrMFA        = errors.New("second factor required")
	ErrExpired    = errors.New("session expired")
	ErrProof      = errors.New("recent verification required")
	ErrBusy       = errors.New("too many attempts")
	ErrPassword   = errors.New("invalid password")
	ErrName       = errors.New("invalid account name")
	ErrNameSame   = errors.New("account name has not changed")
	ErrNameTaken  = errors.New("account name already in use")
	ErrExpiry     = errors.New("invalid or unconfirmed access expiry")
	ErrProfile    = errors.New("invalid account configuration")
	ErrEnrollment = errors.New("invalid or expired enrollment")
	ErrSelf       = errors.New("cannot change your own role or disable your account")
)

type Role string

const (
	Admin       Role = "admin"
	Operator    Role = "operator"
	Viewer      Role = "viewer"
	MaxAccounts      = 256
)

type Access struct {
	Role      Role      `json:"role"`
	AllHosts  bool      `json:"allHosts"`
	Hosts     []string  `json:"hosts"`
	Disabled  bool      `json:"disabled"`
	ExpiresAt time.Time `json:"expiresAt,omitzero"`
}

// ClearExpiry prevents a client unaware of expiry from silently converting
// a temporary grant to a permanent one on the next permissions edit.
type AccessChange struct {
	Access
	ClearExpiry bool `json:"clearExpiry,omitempty"`
}

func (a Access) Expired(now time.Time) bool {
	return !a.ExpiresAt.IsZero() && !now.Before(a.ExpiresAt)
}

func (a Access) auditExpiry(tx *store.Tx, actor store.Actor, name string) error {
	until := "permanent"
	if !a.ExpiresAt.IsZero() {
		until = a.ExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	return tx.Audit(actor, "user.expiry", name+" "+until, "ok")
}

func (a Access) CanSee(id string) bool {
	return !a.Disabled && (a.Role == Admin || ((a.Role == Viewer || a.Role == Operator) && (a.AllHosts || slices.Contains(a.Hosts, id))))
}
func (a Access) CanOperate(id string) bool {
	return (a.Role == Admin || a.Role == Operator) && a.CanSee(id)
}

func (a *Access) normalize(tx *store.Tx, now time.Time, previous time.Time) error {
	if !a.ExpiresAt.IsZero() {
		a.ExpiresAt = a.ExpiresAt.UTC()
		if a.Role == Admin || (a.Expired(now) && !a.ExpiresAt.Equal(previous)) || a.ExpiresAt.Year() > 9999 {
			return ErrExpiry
		}
	}
	switch a.Role {
	case Admin:
		a.AllHosts = true
	case Operator, Viewer:
	default:
		return ErrProfile
	}
	if a.AllHosts {
		a.Hosts = []string{}
		return nil
	}
	if len(a.Hosts) > 1000 {
		return ErrProfile
	}
	for _, id := range a.Hosts {
		if !tx.Has(store.Hosts, id) {
			return ErrProfile
		}
	}
	a.Hosts = slices.Clone(a.Hosts)
	slices.Sort(a.Hosts)
	a.Hosts = slices.Compact(a.Hosts)
	if a.Hosts == nil {
		a.Hosts = []string{}
	}
	return nil
}

// Profile is the only public representation of a platform account.
type Profile struct {
	Access
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	MFA         bool       `json:"mfa"`
	MFARequired bool       `json:"mfaRequired,omitempty"` // Computed at login and for member listings.
	MustChange  bool       `json:"mustChange"`
	Created     time.Time  `json:"created"`
	LastLogin   *time.Time `json:"lastLogin,omitempty"`
	Revision    uint64     `json:"revision"`
}

func (p Profile) NeedsMFA() bool   { return p.MFARequired && !p.MFA }
func (p Profile) Restricted() bool { return p.MustChange || p.NeedsMFA() }

type account struct {
	Profile
	Password hash
	Secret   string
	LastStep uint64
	Recovery [][32]byte
}

type hash struct {
	Salt    []byte
	Digest  []byte
	Version int
}

var validName = regexp.MustCompile(`^[a-z][a-z0-9._-]{1,39}$`)

func normalizeName(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// ParseName normalizes and validates a platform login name.
func ParseName(s string) (string, error) {
	name := normalizeName(s)
	if !validName.MatchString(name) {
		return "", ErrName
	}
	return name, nil
}

func validPassword(s string) bool {
	trimmed := strings.TrimSpace(s)
	return utf8.ValidString(s) && len(s) <= 512 && utf8.RuneCountInString(trimmed) >= 15 &&
		!strings.ContainsAny(s, "\x00\n\r") && len(strings.Trim(trimmed, string([]rune(trimmed)[0]))) > 0
}

func derive(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 3, 64*1024, 2, 32)
}

func makeHash(password string) (hash, error) {
	if !validPassword(password) {
		return hash{}, ErrPassword
	}
	h := hash{Salt: make([]byte, 16), Version: 1}
	rand.Read(h.Salt)
	h.Digest = derive(password, h.Salt)
	return h, nil
}

func (h hash) verify(password string) bool {
	if h.Version != 1 || len(h.Salt) != 16 || len(h.Digest) != 32 || len(password) > 512 {
		return false
	}
	test := derive(password, h.Salt)
	defer clear(test)
	return subtle.ConstantTimeCompare(test, h.Digest) == 1
}

func matchStep(secret, code string, now time.Time, last uint64) (uint64, bool) {
	if len(code) != 6 || secret == "" {
		return 0, false
	}
	step := uint64(now.Unix() / 30)
	for _, n := range []uint64{step, step - 1, step + 1} {
		if n > last && hotp.Validate(code, n, secret) {
			return n, true
		}
	}
	return 0, false
}

// consume verifies a TOTP step or a single-use recovery code. Caller must
// persist the account in the same transaction that granted access.
func (a *account) consume(code string, now time.Time) (recovery bool, err error) {
	if !a.MFA {
		return false, nil
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return false, ErrMFA
	}
	if step, ok := matchStep(a.Secret, code, now, a.LastStep); ok {
		a.LastStep = step
		return false, nil
	}
	key := sha256.Sum256([]byte(code))
	for i, k := range a.Recovery {
		if subtle.ConstantTimeCompare(k[:], key[:]) == 1 {
			a.Recovery = slices.Delete(a.Recovery, i, i+1)
			return true, nil
		}
	}
	return false, ErrAuth
}

func getByName(tx *store.Tx, name string) (account, error) {
	accounts, err := store.All[account](tx, store.Users)
	if err != nil {
		return account{}, err
	}
	for _, acc := range accounts {
		if acc.Name == name {
			return acc, nil
		}
	}
	return account{}, store.ErrNotFound
}

func add(tx *store.Tx, name string, pass hash, access Access, mustChange bool, actor store.Actor, now time.Time) (Profile, error) {
	name, err := ParseName(name)
	if err != nil {
		return Profile{}, ErrProfile
	}
	if err := access.normalize(tx, now, time.Time{}); err != nil {
		return Profile{}, err
	}
	accounts, err := store.All[account](tx, store.Users)
	if err != nil {
		return Profile{}, err
	}
	if len(accounts) >= MaxAccounts {
		return Profile{}, ErrProfile
	}
	for _, acc := range accounts {
		if acc.Name == name {
			return Profile{}, store.ErrConflict
		}
	}
	p := Profile{ID: rand.Text(), Name: name, Access: access, MustChange: mustChange, Revision: 1, Created: now.UTC()}
	if err := tx.Put(store.Users, p.ID, account{Profile: p, Password: pass}); err != nil {
		return Profile{}, err
	}
	if err := tx.Audit(actor, "user.create", name, "ok"); err != nil {
		return Profile{}, err
	}
	if !access.ExpiresAt.IsZero() {
		return p, access.auditExpiry(tx, actor, name)
	}
	return p, nil
}

// Owner returns a seed function for store.Init. No HTTP handler calls this.
func Owner(name, password string) (func(*store.Tx) error, error) {
	name, err := ParseName(name)
	if err != nil {
		return nil, ErrProfile
	}
	pass, err := makeHash(password)
	if err != nil {
		return nil, err
	}
	return func(tx *store.Tx) error {
		_, err := add(tx, name, pass, Access{Role: Admin}, false, store.Actor{Name: "local"}, time.Now())
		return err
	}, nil
}

// ResetLocal requires exclusive database access from the platform host CLI.
func ResetLocal(db *store.DB, name, password string, resetMFA bool) error {
	pass, err := makeHash(password)
	if err != nil {
		return err
	}
	return db.Update(func(tx *store.Tx) error {
		a, err := getByName(tx, normalizeName(name))
		if err != nil {
			return err
		}
		a.Password = pass
		a.MustChange = false
		action := "user.password.local"
		if resetMFA {
			a.clearMFA()
			action = "user.recover.local"
		}
		a.Revision++
		if err := tx.Put(store.Users, a.ID, a); err != nil {
			return err
		}
		return tx.Audit(store.Actor{Name: "local"}, action, a.Name, "ok")
	})
}

func (a *account) clearMFA() {
	a.MFA = false
	a.Secret = ""
	a.Recovery = nil
	a.LastStep = 0
}

// ForgetHost removes orphaned explicit grants in the same transaction as
// node deletion. Node identifiers are random and never reused.
func ForgetHost(tx *store.Tx, id string) error {
	all, err := store.All[account](tx, store.Users)
	if err != nil {
		return err
	}
	for _, a := range all {
		if i := slices.Index(a.Hosts, id); i >= 0 {
			a.Hosts = slices.Delete(a.Hosts, i, i+1)
			if err := tx.Put(store.Users, a.ID, a); err != nil {
				return err
			}
		}
	}
	return nil
}
