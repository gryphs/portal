package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"portal/internal/vault"
)

func TestFreshDatabaseOnRotation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	src, dst := filepath.Join(dir, "old"), filepath.Join(dir, "new")
	old, next := vault.RandomKey(), vault.RandomKey()
	const value = "account-specific-secret-test"
	if err := Init(src, old, func(tx *Tx) error {
		if err := tx.Put(Credentials, "id", value); err != nil {
			return err
		}
		return tx.Audit(Actor{Name: "admin"}, "original", "node", "ok")
	}); err != nil {
		t.Fatal(err)
	}
	db, err := Open(src, old)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.RotateTo(dst, next); err != nil {
		t.Fatal(err)
	}
	if err := db.RotateTo(dst, vault.RandomKey()); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if wrong, err := OpenReadOnly(dst, old); !errors.Is(err, vault.ErrOpen) {
		if wrong != nil {
			wrong.Close()
		}
		t.Fatal(err)
	}
	out, err := Open(dst, next)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if err := out.Verify(); err != nil {
		t.Fatal(err)
	}
	data, err := Read[string](out, Credentials, "id")
	if err != nil || data != value {
		t.Fatal("data not preserved")
	}
	current, err := out.Events(0, 20, nil)
	if err != nil || len(current) != 2 || current[0].Action != "platform.rotate-key" {
		t.Fatal(err, current)
	}
	past, err := db.Events(0, 20, nil)
	if err != nil || len(past) != 1 || past[0] != current[1] {
		t.Fatal("historical signature changed", err)
	}
	binding := binding(Credentials, "id")
	if _, err := out.keys.Open(db.keys.Seal([]byte("ok"), binding), binding); !errors.Is(err, vault.ErrOpen) {
		t.Fatal("data key was reused")
	}
	raw, err := os.ReadFile(dst)
	if err != nil || bytes.Contains(raw, []byte(value)) || bytes.Contains(raw, old) || bytes.Contains(raw, next) {
		t.Fatal("clear material present")
	}
}

func TestRotationRejectsDamagedSource(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	src, dst := filepath.Join(dir, "db"), filepath.Join(dir, "out")
	k := vault.RandomKey()
	if err := Init(src, k, nil); err != nil {
		t.Fatal(err)
	}
	db, err := Open(src, k)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Update(func(tx *Tx) error { return tx.raw.Bucket([]byte(Credentials)).Put([]byte("damaged"), []byte("bad")) }); err != nil {
		t.Fatal(err)
	}
	if err := db.RotateTo(dst, vault.RandomKey()); !errors.Is(err, vault.ErrOpen) {
		t.Fatal(err)
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("published incomplete database")
	}
}
