package identity

import (
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"portal/internal/store"
)

var (
	ErrWorkspace   = errors.New("invalid terminal workspace")
	ErrLayoutCount = errors.New("workspace limit reached")
)

// Workspaces contain references, never PTY contents, browser input, commands,
// login credentials, addresses, fingerprints or reusable connection grants.
type TabRef struct {
	Host     string `json:"host"`
	Revision uint64 `json:"revision"`
}

type Panel struct {
	Axis     string   `json:"axis,omitempty"`
	Size     float64  `json:"size,omitempty"`
	Children []Panel  `json:"children,omitempty"`
	Tabs     []TabRef `json:"tabs,omitempty"`
	Selected int      `json:"selected,omitempty"`
}
type Layout struct {
	Name string `json:"name"`
	Root *Panel `json:"root"`
}
type Workspace struct {
	ID      string    `json:"id"`
	Created time.Time `json:"created"`
	Layout
}

const maxLayouts = 12

func layoutsKey(profileID string) string { return "terminal-layouts.v1." + profileID }

func (p *Panel) walk(depth int, refs *[]TabRef) error {
	if p == nil || depth > 5 || p.Size < 0 || p.Size > 100 {
		return ErrWorkspace
	}
	switch p.Axis {
	case "":
		if len(p.Children) != 0 || len(p.Tabs) == 0 || p.Selected < 0 || p.Selected >= len(p.Tabs) || len(*refs)+len(p.Tabs) > 8 {
			return ErrWorkspace
		}
		*refs = append(*refs, p.Tabs...)
	case "horizontal", "vertical":
		if len(p.Tabs) != 0 || len(p.Children) < 2 || len(p.Children) > 8 || p.Selected != 0 {
			return ErrWorkspace
		}
		for i := range p.Children {
			if err := p.Children[i].walk(depth+1, refs); err != nil {
				return err
			}
		}
	default:
		return ErrWorkspace
	}
	return nil
}

func (l Layout) validate(tx *store.Tx, access Access) error {
	if l.Name == "" || utf8.RuneCountInString(l.Name) > 36 || strings.ContainsFunc(l.Name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) }) {
		return ErrWorkspace
	}
	var refs []TabRef
	if err := l.Root.walk(0, &refs); err != nil {
		return err
	}
	count := map[string]int{}
	for _, r := range refs {
		if len(r.Host) != 26 || r.Revision == 0 || count[r.Host] >= 4 {
			return ErrWorkspace
		}
		count[r.Host]++
		if !access.CanOperate(r.Host) {
			return ErrDenied
		}
		// Read only the fields needed here, never the credential bucket.
		host, err := store.Get[struct {
			Revision uint64
			Disabled bool
		}](tx, store.Hosts, r.Host)
		if errors.Is(err, store.ErrNotFound) {
			return store.ErrConflict
		}
		if err != nil {
			return err
		}
		if host.Disabled || host.Revision != r.Revision {
			return store.ErrConflict
		}
	}
	return nil
}

func (s *Service) terminalAccount(tx *store.Tx, who Session) (account, error) {
	if who.Context.Err() != nil {
		return account{}, ErrExpired
	}
	a, err := s.latest(tx, who.Profile.ID, who.Profile.Revision)
	if err != nil {
		return account{}, err
	}
	if a.Role == Viewer || a.MustChange || who.Profile.Restricted() {
		return account{}, ErrDenied
	}
	return a, nil
}

func (s *Service) userLayouts(tx *store.Tx, who Session) (string, Access, []Workspace, error) {
	a, err := s.terminalAccount(tx, who)
	if err != nil {
		return "", Access{}, nil, err
	}
	key := layoutsKey(a.ID)
	list := []Workspace{}
	if tx.Has(store.Settings, key) {
		list, err = store.Get[[]Workspace](tx, store.Settings, key)
	}
	return key, a.Access, list, err
}

func (s *Service) Workspaces(who Session) ([]Workspace, error) {
	var out []Workspace
	err := s.db.View(func(tx *store.Tx) error {
		_, access, items, err := s.userLayouts(tx, who)
		if err != nil {
			return err
		}
		for i := range items {
			err := items[i].validate(tx, access)
			if errors.Is(err, ErrDenied) || errors.Is(err, store.ErrConflict) {
				// Deleted, reassigned, changed or disabled nodes invalidate the
				// whole preset. Its owner may still remove it.
				items[i].Root = nil
			} else if err != nil {
				return err
			}
		}
		out = items
		return nil
	})
	return out, err
}

func (s *Service) SaveWorkspace(who Session, ip string, input Layout) (Workspace, error) {
	input.Name = strings.TrimSpace(input.Name)
	entry := Workspace{ID: rand.Text(), Created: s.now().UTC(), Layout: input}
	err := s.db.Update(func(tx *store.Tx) error {
		key, access, items, err := s.userLayouts(tx, who)
		if err != nil {
			return err
		}
		if len(items) >= maxLayouts {
			return ErrLayoutCount
		}
		for _, w := range items {
			if strings.EqualFold(w.Name, entry.Name) {
				return store.ErrConflict
			}
		}
		if err := input.validate(tx, access); err != nil {
			return err
		}
		if err := tx.Put(store.Settings, key, append(items, entry)); err != nil {
			return err
		}
		return tx.Audit(who.actor(ip), "workspace.save", entry.ID, "ok")
	})
	return entry, err
}

func (s *Service) DeleteWorkspace(who Session, ip, id string) error {
	return s.db.Update(func(tx *store.Tx) error {
		key, _, items, err := s.userLayouts(tx, who)
		if err != nil {
			return err
		}
		index := slices.IndexFunc(items, func(w Workspace) bool { return w.ID == id })
		if index < 0 {
			return store.ErrNotFound
		}
		if err := tx.Put(store.Settings, key, slices.Delete(items, index, index+1)); err != nil {
			return err
		}
		return tx.Audit(who.actor(ip), "workspace.delete", id, "ok")
	})
}
