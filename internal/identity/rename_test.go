package identity

import (
	"crypto/rand"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"portal/internal/store"
)

func TestRenamePreservesAccount(t *testing.T) {
	s, now := testService(t)
	who, _ := signIn(t, s)
	id := who.Profile.ID
	host := rand.Text()
	if err := s.db.Update(func(tx *store.Tx) error {
		return tx.Put(store.Hosts, host, TabRef{Revision: 1})
	}); err != nil {
		t.Fatal(err)
	}
	snippet, err := s.SaveSnippet(who, ip, "", SnippetDraft{Name: "status", Text: "uptime"})
	if err != nil {
		t.Fatal(err)
	}
	workspace, err := s.SaveWorkspace(who, ip, Layout{Name: "nodes", Root: &Panel{Tabs: []TabRef{{Host: host, Revision: 1}}}})
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := s.BeginMFA(who, ip, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(enrollment.Secret, *now)
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := s.FinishMFA(who, ip, code)
	if err != nil {
		t.Fatal(err)
	}
	first, token1, err := s.Login("admin", testPassword, recovery[0], ip, "first")
	if err != nil {
		t.Fatal(err)
	}
	second, token2, err := s.Login("admin", testPassword, recovery[1], ip, "second")
	if err != nil {
		t.Fatal(err)
	}
	prior, err := store.Read[account](s.db, store.Users, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Rename(first, ip, id, first.Profile.Revision, "  Ops.Lead  "); err != nil {
		t.Fatal(err)
	}
	if first.Context.Err() == nil || second.Context.Err() == nil {
		t.Fatal("existing session contexts survived rename")
	}
	for _, token := range []string{token1, token2} {
		if _, err := s.Lookup(token); !errors.Is(err, ErrExpired) {
			t.Fatal("existing session token survived rename", err)
		}
	}
	if err := s.Rename(first, ip, id, first.Profile.Revision, "other-name"); !errors.Is(err, ErrExpired) {
		t.Fatal("existing session authorized a second rename", err)
	}
	if _, err := s.authenticate(prior, recovery[2], ip, "session.login"); !errors.Is(err, ErrExpired) {
		t.Fatal("in-flight old-name authentication succeeded", err)
	}
	current, err := store.Read[account](s.db, store.Users, id)
	if err != nil {
		t.Fatal(err)
	}
	prior.Name = "ops.lead"
	prior.Revision++
	if !reflect.DeepEqual(current, prior) {
		t.Fatal("rename changed data beyond the login name and revision")
	}
	if _, _, err := s.Login("admin", testPassword, recovery[2], ip, ""); !errors.Is(err, ErrAuth) {
		t.Fatal("accepted old login name", err)
	}
	if _, _, err := s.Login("ops.lead", testPassword, "", ip, ""); !errors.Is(err, ErrMFA) {
		t.Fatal("MFA requirement was lost", err)
	}
	*now = now.Add(time.Minute)
	code, err = totp.GenerateCode(enrollment.Secret, *now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Login("ops.lead", testPassword, code, ip, ""); err != nil {
		t.Fatal("original authenticator failed after rename", err)
	}
	renamed, _, err := s.Login("ops.lead", testPassword, recovery[2], ip, "")
	if err != nil || renamed.Profile.ID != id || renamed.User != "ops.lead" {
		t.Fatal("new login name failed", err)
	}
	snippets, err := s.Snippets(renamed)
	if err != nil || len(snippets) != 1 || snippets[0].ID != snippet.ID {
		t.Fatal("snippet disappeared", err)
	}
	workspaces, err := s.Workspaces(renamed)
	if err != nil || len(workspaces) != 1 || workspaces[0].ID != workspace.ID || workspaces[0].Root == nil {
		t.Fatal("workspace disappeared", err)
	}
	events, err := s.db.Events(0, 10, func(e store.Event) bool { return e.Action == "user.rename" || e.Action == "user.create" })
	if err != nil || len(events) != 2 || events[0].Name != "admin" || events[0].Target != "admin → ops.lead · "+id || events[1].Target != "admin" {
		t.Fatal("account history missing", events, err)
	}
	if err := s.db.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestRenameConcurrentNameClaim(t *testing.T) {
	s, now := testService(t)
	admin, _ := signIn(t, s)
	first, err := s.Create(admin, ip, "first", testPassword, Access{Role: Viewer})
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Create(admin, ip, "second", testPassword, Access{Role: Viewer, AllHosts: true, ExpiresAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	initialTime := *now
	*now = now.Add(ProofTimeout)
	if err := s.Rename(admin, ip, first.ID, first.Revision, "taken"); !errors.Is(err, ErrProof) {
		t.Fatal("rename accepted expired verification", err)
	}
	*now = initialTime
	results := make(chan error, 2)
	for _, p := range []Profile{first, second} {
		go func() { results <- s.Rename(admin, ip, p.ID, p.Revision, "  TAKEN  ") }()
	}
	if one, two := <-results, <-results; !(one == nil && errors.Is(two, ErrNameTaken)) && !(two == nil && errors.Is(one, ErrNameTaken)) {
		t.Fatal("expected exactly one rename", one, two)
	}
	for _, p := range []Profile{first, second} {
		current, err := store.Read[Profile](s.db, store.Users, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		if current.Name == "taken" {
			p.Name = "taken"
			p.Revision++
		}
		if !reflect.DeepEqual(current, p) {
			t.Fatal("rename changed data beyond the login name and revision", current)
		}
	}
	events, err := s.db.Events(0, 10, func(e store.Event) bool { return e.Action == "user.rename" })
	if err != nil || len(events) != 1 {
		t.Fatal("failed rename changed audit", events, err)
	}
}
