package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"portal/internal/identity"
	"portal/internal/linux"
	"portal/internal/remote"
	"portal/internal/sshtest"
	"portal/internal/store"
	"portal/internal/vault"
)

func inventoryFixture(t *testing.T) (*Service, *sshtest.Server, Input) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "state", "portal.db")
	k := vault.RandomKey()
	if err := store.Init(p, k, nil); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(p, k)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	testServer := sshtest.New(t, nil)
	policy, _ := remote.ParsePolicy("127.0.0.1/32")
	s := New(db, policy)
	t.Cleanup(s.Close)
	input := Input{
		Details:     Details{Name: "Tokyo Edge", Group: "production", Tags: []string{"Edge", "Edge"}, Note: "do not expose"},
		Endpoint:    remote.Endpoint{Address: "127.0.0.1", Port: testServer.Port, User: "root"},
		Fingerprint: testServer.Fingerprint,
		Credential:  &remote.Credential{Mode: "password", Password: sshtest.Password},
	}
	return s, testServer, input
}

func TestInventoryLifecycle(t *testing.T) {
	s, server, in := inventoryFixture(t)
	ctx := t.Context()
	actor := store.Actor{Name: "ops"}
	info, err := s.Probe(ctx, in.Endpoint, actor)
	if err != nil || info.Fingerprint != in.Fingerprint {
		t.Fatal(err)
	}
	h, err := s.Save(ctx, "", in, actor)
	if err != nil || h.Revision != 1 || len(h.Tags) != 1 {
		t.Fatal(err)
	}
	list, err := s.List(identity.Access{Role: identity.Admin})
	if err != nil || len(list) != 1 {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(list)
	if strings.Contains(string(raw), sshtest.Password) {
		t.Fatal("exposed password")
	}
	visible, err := s.List(identity.Access{Role: identity.Viewer, Hosts: []string{h.ID}})
	if err != nil || len(visible) != 1 || visible[0].Note != "" {
		t.Fatal("viewer scope")
	}
	if hidden, err := s.List(identity.Access{Role: identity.Operator}); err != nil || len(hidden) > 0 {
		t.Fatal("scope")
	}
	in.Revision = h.Revision
	in.Credential = nil
	in.Port++
	if _, err := s.Save(ctx, h.ID, in, actor); !errors.Is(err, ErrRebind) {
		t.Fatal(err)
	}
	in.Port--
	in.Fingerprint = "SHA256:" + strings.Repeat("x", 43)
	if _, err := s.Save(ctx, h.ID, in, actor); !errors.Is(err, ErrRebind) {
		t.Fatal(err)
	}
	if server.AuthRequests.Load() != 1 {
		t.Fatal("credential sent to altered target")
	}
	in.Fingerprint = h.Fingerprint
	in.Credential = &remote.Credential{Mode: "password", Password: "invalid"}
	if _, err := s.Save(ctx, h.ID, in, actor); !errors.Is(err, remote.ErrAuth) {
		t.Fatal(err)
	}
	ok := func(context.Context, *remote.Tools) error { return nil }
	if err := s.Tools(ctx, h.ID, h.Revision, linux.Change{}, ok); err != nil {
		t.Fatal("failed rotation broke saved login", err)
	}
	in.Credential = &remote.Credential{Mode: "key", PrivateKey: server.PrivateKey}
	rotated, err := s.Save(ctx, h.ID, in, actor)
	if err != nil || rotated.Mode != "key" || rotated.Revision != 2 {
		t.Fatal(err)
	}
	if err := s.Tools(ctx, h.ID, rotated.Revision, linux.Change{}, ok); err != nil {
		t.Fatal(err)
	}
	in.Credential = nil
	if _, err := s.Save(ctx, h.ID, in, actor); !errors.Is(err, store.ErrConflict) {
		t.Fatal("stale edit", err)
	}
	in.Revision = 2
	in.Disabled = true
	disabled, err := s.Save(ctx, h.ID, in, actor)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Tools(ctx, h.ID, rotated.Revision, linux.Change{}, ok); !errors.Is(err, ErrDisabled) {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, h.ID, 1, actor); !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, h.ID, disabled.Revision, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Host(h.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := store.Read[remote.Credential](s.db, store.Credentials, h.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if err := s.db.Verify(); err != nil {
		t.Fatal(err)
	}
	events, err := s.db.Events(0, 100, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(events)
	if strings.Contains(string(raw), sshtest.Password) || strings.Contains(string(raw), "PRIVATE KEY") {
		t.Fatal("secrets in audit")
	}
}

func TestLoginKeyMetadata(t *testing.T) {
	s, server, in := inventoryFixture(t)
	ctx := t.Context()
	actor := store.Actor{Name: "ops"}
	password := in.Credential
	in.Credential = &remote.Credential{Mode: "key", PrivateKey: server.PrivateKey}
	h, err := s.Save(ctx, "", in, actor)
	if err != nil || h.LoginKey == nil || h.LoginKey.Fingerprint == h.Fingerprint || h.LoginKey.Type != "ssh-ed25519" {
		t.Fatal("login public key", err)
	}
	for _, role := range []identity.Role{identity.Admin, identity.Operator, identity.Viewer} {
		scope := identity.Access{Role: role, Hosts: []string{h.ID}}
		list, err := s.List(scope)
		if err != nil || len(list) != 1 {
			t.Fatal(err)
		}
		raw, _ := json.Marshal([]Host{list[0], h.ForAccess(scope)})
		if strings.Contains(string(raw), "PRIVATE KEY") || strings.Contains(string(raw), sshtest.Password) {
			t.Fatal("unexpected secret")
		}
		if strings.Contains(string(raw), h.LoginKey.Fingerprint) != (role == identity.Admin) {
			t.Fatal("wrong visibility", role)
		}
	}
	in.Revision = h.Revision
	in.Credential = nil
	in.Group = "new"
	saved, err := s.Save(ctx, h.ID, in, actor)
	if err != nil || saved.LoginKey == nil || *saved.LoginKey != *h.LoginKey {
		t.Fatal("public key lost during edit", err)
	}
	in.Revision = saved.Revision
	in.Credential = password
	updated, err := s.Save(ctx, h.ID, in, actor)
	if err != nil || updated.LoginKey != nil {
		t.Fatal("fingerprint kept after password rotation", err)
	}
}
