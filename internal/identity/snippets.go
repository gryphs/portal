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
	ErrSnippet      = errors.New("invalid personal command")
	ErrSnippetLimit = errors.New("too many personal commands")
)

const maxSnippets = 64

// Snippets are private notes, never jobs. This package has no way to run them
// or address a host. Store and audit them separately from terminal workspaces.
type SnippetDraft struct {
	Name     string `json:"name"`
	Group    string `json:"group"`
	Text     string `json:"text"`
	Revision uint64 `json:"revision"`
}

type Snippet struct {
	ID string `json:"id"`
	SnippetDraft
	Updated time.Time `json:"updated"`
}

func snippetsKey(user string) string { return "terminal-snippets.v1." + user }

func safeLine(value string, limit int) bool {
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > limit {
		return false
	}
	for _, r := range value {
		// Reject terminal controls, bidi overrides, zero-width format characters
		// and Unicode line separators even when sent directly through the API.
		if !unicode.IsPrint(r) || r == utf8.RuneError || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) {
			return false
		}
	}
	return true
}

func (d *SnippetDraft) check() error {
	if !safeLine(d.Name, 40) || !safeLine(d.Group, 24) || !safeLine(d.Text, 1024) {
		return ErrSnippet
	}
	d.Name = strings.TrimSpace(d.Name)
	d.Group = strings.TrimSpace(d.Group)
	// Retain intentional spaces, e.g. a trailing space before an argument.
	if d.Name == "" || strings.TrimSpace(d.Text) == "" {
		return ErrSnippet
	}
	return nil
}

func (s *Service) userSnippets(tx *store.Tx, who Session) (string, []Snippet, error) {
	a, err := s.terminalAccount(tx, who)
	if err != nil {
		return "", nil, err
	}
	key := snippetsKey(a.ID)
	list := []Snippet{}
	if tx.Has(store.Settings, key) {
		list, err = store.Get[[]Snippet](tx, store.Settings, key)
	}
	return key, list, err
}

func (s *Service) Snippets(who Session) ([]Snippet, error) {
	var list []Snippet
	err := s.db.View(func(tx *store.Tx) error {
		var err error
		_, list, err = s.userSnippets(tx, who)
		return err
	})
	return list, err
}

func (s *Service) SaveSnippet(who Session, ip, id string, d SnippetDraft) (Snippet, error) {
	var saved Snippet
	if err := d.check(); err != nil {
		return saved, err
	}
	err := s.db.Update(func(tx *store.Tx) error {
		key, list, err := s.userSnippets(tx, who)
		if err != nil {
			return err
		}
		action := "snippet.create"
		if id == "" {
			if d.Revision != 0 {
				return ErrSnippet
			}
			if len(list) >= maxSnippets {
				return ErrSnippetLimit
			}
			id = rand.Text()
		} else {
			action = "snippet.update"
			at := slices.IndexFunc(list, func(n Snippet) bool { return n.ID == id })
			if at < 0 {
				return store.ErrNotFound
			}
			if list[at].Revision != d.Revision {
				return store.ErrConflict
			}
			list = slices.Delete(list, at, at+1)
		}
		for _, n := range list {
			if strings.EqualFold(n.Group, d.Group) && strings.EqualFold(n.Name, d.Name) {
				return store.ErrConflict
			}
		}
		d.Revision++
		saved = Snippet{id, d, s.now().UTC()}
		if err := tx.Put(store.Settings, key, slices.Insert(list, 0, saved)); err != nil {
			return err
		}
		// Do not copy the command, name or group into an administrator-visible log.
		return tx.Audit(who.actor(ip), action, id, "ok")
	})
	return saved, err
}

func (s *Service) DeleteSnippet(who Session, ip, id string, revision uint64) error {
	return s.db.Update(func(tx *store.Tx) error {
		key, list, err := s.userSnippets(tx, who)
		if err != nil {
			return err
		}
		at := slices.IndexFunc(list, func(n Snippet) bool { return n.ID == id })
		if at < 0 {
			return store.ErrNotFound
		}
		if list[at].Revision != revision {
			return store.ErrConflict
		}
		if err := tx.Put(store.Settings, key, slices.Delete(list, at, at+1)); err != nil {
			return err
		}
		return tx.Audit(who.actor(ip), "snippet.delete", id, "ok")
	})
}
