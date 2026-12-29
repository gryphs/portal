package identity

import (
	"errors"
	"fmt"
	"testing"

	"portal/internal/store"
)

func TestCommandRevisionAndLimit(t *testing.T) {
	s, _ := testService(t)
	who, _ := signIn(t, s)
	d := SnippetDraft{Name: "Logs", Group: "Linux", Text: "ls -l 零"}
	initial, err := s.SaveSnippet(who, ip, "", d)
	if err != nil {
		t.Fatal(err)
	}
	d.Name = "  LOGS "
	d.Group = "linux"
	if _, err := s.SaveSnippet(who, ip, "", d); !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
	replies := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := s.SaveSnippet(who, ip, initial.ID, initial.SnippetDraft)
			replies <- err
		}()
	}
	a, b := <-replies, <-replies
	if a != nil {
		a, b = b, a
	}
	if a != nil || !errors.Is(b, store.ErrConflict) {
		t.Fatalf("expected one edit, got %v and %v", a, b)
	}
	for i := 1; i < maxSnippets; i++ {
		d.Name = fmt.Sprintf("Snippet %d", i)
		if _, err := s.SaveSnippet(who, ip, "", d); err != nil {
			t.Fatal(err)
		}
	}
	d.Name = "last"
	if _, err := s.SaveSnippet(who, ip, "", d); !errors.Is(err, ErrSnippetLimit) {
		t.Fatal(err)
	}
	if err := s.Revoke(who, who.ID, ip); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Snippets(who); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
	if err := s.DeleteSnippet(who, ip, initial.ID, 2); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
}
