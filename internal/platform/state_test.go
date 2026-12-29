package platform

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"portal/internal/store"
	"portal/internal/vault"
)

func TestStateAndBackup(t *testing.T) {
	dir := t.TempDir()
	p := Paths{Dir: filepath.Join(dir, "state"), Key: filepath.Join(dir, "keys", "master.key")}
	c, err := p.Init("admin", "a real password of sufficient length", []string{"192.0.2.2"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Init("admin", "other password of sufficient length", nil); !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
	db, err := p.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	public, err := p.PublicCertificate()
	if err != nil || public.Fingerprint != c.Fingerprint {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "snapshot")
	if err := Backup(db, path); err != nil {
		t.Fatal(err)
	}
	if err := Backup(db, path); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if _, err := store.Open(path, vault.RandomKey()); !errors.Is(err, vault.ErrOpen) {
		t.Fatal(err)
	}
	k, err := vault.ReadKey(p.Key)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := store.Open(path, k)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	if err := instance.Verify(); err != nil {
		t.Fatal(err)
	}
}
