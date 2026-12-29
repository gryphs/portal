package service

import (
	"errors"
	"os"
	"testing"
)

func TestDynamicIdentityCheck(t *testing.T) {
	m, _, _ := testManager(t, false)
	const dir = "/run/credentials/portal.service"
	for _, tc := range []struct {
		uid, gid  int
		directory string
		ok        bool
	}{
		{61184, 65519, dir, true}, {65519, 61184, dir, true}, {0, 62000, dir, false}, {62000, 0, dir, false},
		{65000, 65520, dir, false}, {61183, 62000, dir, false}, {62000, 62000, "/other", false},
	} {
		err := m.checkDynamic(tc.uid, tc.gid, tc.directory)
		if (err == nil) != tc.ok {
			t.Fatal(tc, err)
		}
	}
	for _, tc := range []struct {
		file, entry string
		collision   bool
	}{
		{"passwd", "portal-svc:x:1001:1001:User:/tmp:/bin/sh", true},
		{"group", "portal-svc:x:1100:", true},
		{"group", "privileged:x:700:alice,portal-svc,bob", true},
		{"passwd", "other:x:62000:1000:user:/tmp:/bin/sh", false},
		{"passwd", "other:x:1001:62000:user:/tmp:/bin/sh", false},
		{"group", "account:x:62000:", false},
	} {
		path := m.path("/etc/" + tc.file)
		if err := os.WriteFile(path, []byte(tc.entry+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := m.checkDynamic(62000, 62000, dir); !errors.Is(err, ErrIdentity) {
			t.Fatal(tc, err)
		}
		if err := m.checkIdentity(0, 0); errors.Is(err, ErrIdentity) != tc.collision {
			t.Fatal(tc, err)
		}
		if tc.collision {
			if err := m.Prepare(t.Context()); !errors.Is(err, ErrIdentity) {
				t.Fatalf("installer ignored %s: %v", tc.file, err)
			}
		}
		if err := os.WriteFile(path, nil, 0644); err != nil {
			t.Fatal(err)
		}
	}
}
func TestIdentityCollisionPreservesStopAndRemoval(t *testing.T) {
	m, bin, _ := testManager(t, false)
	if _, err := m.Paths().Init("admin", "test managed identity password", nil); err != nil {
		t.Fatal(err)
	}
	if err := m.Install(t.Context(), bin, "1", Config{}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.path("/etc/passwd"), []byte("portal-svc:x:1010:1010:user:/tmp:/bin/sh\n"), 0644); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"start", "restart"} {
		if _, err := m.Manage(t.Context(), a); !errors.Is(err, ErrIdentity) {
			t.Fatal(a, err)
		}
	}
	if _, err := m.Upgrade(t.Context(), bin, "2", Changes{}); !errors.Is(err, ErrIdentity) {
		t.Fatal(err)
	}
	if _, err := m.Manage(t.Context(), "stop"); err != nil {
		t.Fatal(err)
	}
	if err := m.Uninstall(t.Context()); err != nil {
		t.Fatal(err)
	}
}
