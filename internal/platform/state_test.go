package platform

import (
	"bytes"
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

func TestRestoreNewInstance(t *testing.T) {
	dir := t.TempDir()
	p := Paths{Dir: filepath.Join(dir, "main"), Key: filepath.Join(dir, "key")}
	cert, err := p.Init("admin", "a real password of sufficient length", nil)
	if err != nil {
		t.Fatal(err)
	}
	db, err := p.Open()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "backup")
	if err = Backup(db, path); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := p.Restore(path, nil); !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
	orig, _ := os.ReadFile(path)
	target := Paths{Dir: filepath.Join(dir, "restored"), Key: filepath.Join(dir, "wrong")}
	if err := vault.WriteNew(target.Key, vault.RandomKey()); err != nil {
		t.Fatal(err)
	}
	if _, err := target.Restore(path, nil); !errors.Is(err, vault.ErrOpen) {
		t.Fatal(err)
	}
	if _, err := os.Stat(target.Database()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("wrong key published instance")
	}
	target.Key = p.Key
	c, err := target.Restore(path, nil)
	if err != nil || c.Fingerprint != cert.Fingerprint {
		t.Fatal(err, c.Fingerprint)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(orig, got) {
		t.Fatal("backup altered")
	}
	db, err = target.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.Verify(); err != nil {
		t.Fatal(err)
	}
	events, err := db.Events(0, 1, nil)
	if err != nil || len(events) != 1 || events[0].Action != "platform.restore" {
		t.Fatal(events, err)
	}
}
