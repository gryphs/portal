package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"portal/internal/vault"
)

var actor = Actor{Name: "ops", IP: "192.0.2.1"}

func openDB(t *testing.T) (*DB, []byte, string) {
	t.Helper()
	p, k := filepath.Join(t.TempDir(), "state", "portal.db"), vault.RandomKey()
	if err := Init(p, k, nil); err != nil {
		t.Fatal(err)
	}
	db, err := Open(p, k)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, k, p
}

func TestAtomicInit(t *testing.T) {
	p, k := filepath.Join(t.TempDir(), "state", "portal.db"), vault.RandomKey()
	if err := Init(p, k, func(tx *Tx) error { return ErrConflict }); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := Init(p, k, nil); err != nil {
		t.Fatal(err)
	}
	if err := Init(p, vault.RandomKey(), nil); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if _, err := Open(p, vault.RandomKey()); !errors.Is(err, vault.ErrOpen) {
		t.Fatal(err)
	}
	db, err := Open(p, k)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestEncryptedTransactionAndSnapshot(t *testing.T) {
	db, k, p := openDB(t)
	const secret = "sentinel-credential:keep-secret"
	err := db.Update(func(tx *Tx) error {
		if err := tx.Put(Credentials, "a", secret); err != nil {
			return err
		}
		return tx.Audit(actor, "host.add", "alpha", "ok")
	})
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *Tx) error {
		if err := tx.Delete(Credentials, "a"); err != nil {
			return err
		}
		if err := tx.Audit(actor, "host.delete", "alpha", "ok"); err != nil {
			return err
		}
		return ErrConflict
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := db.Snapshot(&buf); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(buf.Bytes(), []byte(secret)) || bytes.Contains(buf.Bytes(), []byte("host.add")) {
		t.Fatal("unencrypted records")
	}
	if err := vault.WriteNew(p+".copy", buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	copyDB, err := Open(p+".copy", k)
	if err != nil {
		t.Fatal(err)
	}
	defer copyDB.Close()
	if err := copyDB.Verify(); err != nil {
		t.Fatal(err)
	}
	if got, err := Read[string](copyDB, Credentials, "a"); err != nil || got != secret {
		t.Fatal(err)
	}
	if events, err := copyDB.Events(0, 10, nil); err != nil || len(events) != 1 || events[0].Action != "host.add" {
		t.Fatal(events, err)
	}
	err = db.Update(func(tx *Tx) error {
		b := tx.raw.Bucket([]byte(Credentials))
		return b.Put([]byte("b"), b.Get([]byte("a")))
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Verify(); !errors.Is(err, vault.ErrOpen) {
		t.Fatal(err)
	}
}

func TestChainRetentionAndGaps(t *testing.T) {
	db, _, _ := openDB(t)
	for range 10 {
		if err := db.Update(func(tx *Tx) error { return tx.appendEvent(actor, "test", "target", "ok", 4) }); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Verify(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		before uint64
		limit  int
		want   []uint64
	}{
		{0, 2, []uint64{10, 9}}, {9, 2, []uint64{8, 7}}, {7, 2, nil}, {6, 2, nil}, {11, 1, []uint64{10}},
	}
	for _, c := range cases {
		got, err := db.Events(c.before, c.limit, nil)
		if err != nil || len(got) != len(c.want) {
			t.Fatal(c, got, err)
		}
		for i := range got {
			if got[i].Seq != c.want[i] {
				t.Fatal(c, got)
			}
		}
	}
	err := db.Update(func(tx *Tx) error { return tx.Delete(audit, sequence(8)) })
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Verify(); !errors.Is(err, ErrChain) {
		t.Fatal(err)
	}
}

func TestConcurrentAudit(t *testing.T) {
	db, _, _ := openDB(t)
	var wg sync.WaitGroup
	for range 30 {
		wg.Go(func() {
			if err := db.Audit(actor, "access", "node", "ok"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if err := db.Verify(); err != nil {
		t.Fatal(err)
	}
	events, err := db.Events(0, 100, nil)
	if err != nil || len(events) != 30 {
		t.Fatal(err, len(events))
	}
}
