package platform

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	bolt "go.etcd.io/bbolt"
	"portal/internal/vault"
)

func rotationFixture(t *testing.T) (Paths, string) {
	t.Helper()
	base := t.TempDir()
	p := Paths{Dir: filepath.Join(base, "data"), Key: filepath.Join(base, "keys", "master.key")}
	if _, err := p.Init("admin", "a real password of sufficient length", nil); err != nil {
		t.Fatal(err)
	}
	return p, filepath.Join(base, "previous")
}

func TestRotateRepeatedly(t *testing.T) {
	p, previous := rotationFixture(t)
	cert, err := p.PublicCertificate()
	if err != nil {
		t.Fatal(err)
	}
	db, err := p.Open()
	if err != nil {
		t.Fatal(err)
	}
	snapshot := previous + ".db"
	if err := Backup(db, snapshot); err != nil {
		t.Fatal(err)
	}
	if err := p.Rotate(previous, false); !errors.Is(err, bolt.ErrTimeout) {
		t.Fatal(err)
	}
	db.Close()
	if err := p.Rotate(p.Key, false); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if err := p.Rotate(filepath.Join(p.Dir, "old.key"), false); err == nil {
		t.Fatal("old key inside data directory")
	}
	if err := p.Rotate(previous, false); err != nil {
		t.Fatal(err)
	}
	old, err := vault.ReadKey(previous)
	if err != nil {
		t.Fatal(err)
	}
	if err := authenticate(snapshot, old); err != nil {
		t.Fatal(err)
	}
	if err := authenticate(p.Database(), old); !errors.Is(err, vault.ErrOpen) {
		t.Fatal(err)
	}
	if err := p.Rotate(previous, false); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if err := p.Rotate(previous+"-2", false); err != nil {
		t.Fatal(err)
	}
	db, err = p.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Verify(); err != nil {
		t.Fatal(err)
	}
	events, err := db.Events(0, 2, nil)
	if err != nil || len(events) != 2 || events[1].Action != "platform.rotate-key" || events[0].Previous != events[1].Signature {
		t.Fatal(err, events)
	}
	c, err := p.EnsureCertificate(db, nil, false)
	if err != nil || c.Fingerprint != cert.Fingerprint {
		t.Fatal("certificate changed", err)
	}
}

func TestRotationResumesAfterEachPublication(t *testing.T) {
	for step := 0; step < 3; step++ {
		t.Run([]string{"ready", "database", "key"}[step], func(t *testing.T) {
			p, previous := rotationFixture(t)
			if err := p.prepareRotation(previous); err != nil {
				t.Fatal(err)
			}
			raw, err := vault.ReadPrivate(p.receipt(), 2048)
			if err != nil {
				t.Fatal(err)
			}
			var r rotation
			if err = json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			if step >= 1 {
				if err := os.Rename(p.stagedDB(r.ID), p.Database()); err != nil {
					t.Fatal(err)
				}
			}
			if step >= 2 {
				if err := os.Rename(p.stagedKey(r.ID), p.Key); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := p.Open(); !errors.Is(err, ErrRotationPending) {
				t.Fatal(err)
			}
			if err := p.Rotate(previous+"2", false); !errors.Is(err, ErrRotationPending) {
				t.Fatal(err)
			}
			if err := p.Rotate("", true); err != nil {
				t.Fatal(err)
			}
			if err := p.Rotate("", true); !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			db, err := p.Open()
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := db.Verify(); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{p.receipt(), p.stagedKey(r.ID), p.stagedDB(r.ID)} {
				if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestRotationRejectsModifiedState(t *testing.T) {
	p, previous := rotationFixture(t)
	if err := p.prepareRotation(previous); err != nil {
		t.Fatal(err)
	}
	raw, err := vault.ReadPrivate(p.receipt(), 2048)
	if err != nil {
		t.Fatal(err)
	}
	var r rotation
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	before, _ := fileID(p.Database())
	for _, name := range []string{p.receipt(), p.stagedKey(r.ID), p.stagedDB(r.ID)} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		bad := bytes.Clone(data)
		bad[len(bad)/2] ^= 1
		if err := os.WriteFile(name, bad, 0600); err != nil {
			t.Fatal(err)
		}
		if err := p.Rotate("", true); !errors.Is(err, ErrRotationMismatch) {
			t.Fatal(err, name)
		}
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
		if got, err := fileID(p.Database()); err != nil || got != before {
			t.Fatal("live database changed")
		}
	}
	if err := p.Rotate("", true); err != nil {
		t.Fatal(err)
	}
}

func TestRotateWithStandaloneKey(t *testing.T) {
	p, previous := rotationFixture(t)
	newPath := filepath.Join(p.Dir, "master.key")
	if err := os.Rename(p.Key, newPath); err != nil {
		t.Fatal(err)
	}
	p.Key = newPath
	if err := p.Rotate(previous, false); err != nil {
		t.Fatal(err)
	}
	db, err := p.Open()
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
}

func TestRetiredKeyOutsideInstanceTree(t *testing.T) {
	p, other := rotationFixture(t)
	child := filepath.Join(p.Dir, "keys", "archive")
	if err := os.MkdirAll(child, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(filepath.Dir(other), "alias")
	if err := os.Symlink(p.Dir, alias); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{p.Dir, child, alias, filepath.Join(alias, "keys", "archive")} {
		old := filepath.Join(dir, "retired")
		if err := p.Rotate(old, false); err == nil {
			t.Fatal("published old key inside the data tree", dir)
		}
		if _, err := os.Lstat(old); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("left key material", err)
		}
		if err := p.checkRotation(); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"installation.json", "rollback.json"} {
		if err := p.Rotate(filepath.Join(filepath.Dir(p.Key), name), false); !errors.Is(err, vault.ErrPermissions) {
			t.Fatal("managed name", err)
		}
	}
	sibling := p.Dir + "-external"
	if err := os.Mkdir(sibling, 0700); err != nil {
		t.Fatal(err)
	}
	if err := p.Rotate(filepath.Join(sibling, "retired"), false); err != nil {
		t.Fatal(err)
	}
}
