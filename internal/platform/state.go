// Package platform manages the local Portal instance independently of the
// HTTP API. The only bootstrap and recovery interfaces are local commands.
package platform

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"portal/internal/identity"
	"portal/internal/store"
	"portal/internal/transport"
	"portal/internal/vault"
)

type Paths struct {
	Dir string
	Key string
}

func (p Paths) Database() string    { return filepath.Join(p.Dir, "portal.db") }
func (p Paths) Certificate() string { return filepath.Join(p.Dir, "portal.crt") }

func (p Paths) Initialized() (bool, error) {
	if err := p.checkRotation(); err != nil {
		return false, err
	}
	fi, err := os.Lstat(p.Database())
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() {
		return false, vault.ErrPermissions
	}
	return true, nil
}

func (p Paths) Init(admin, password string, extra []string) (transport.Certificate, error) {
	if ready, err := p.Initialized(); err != nil {
		return transport.Certificate{}, err
	} else if ready {
		return transport.Certificate{}, store.ErrConflict
	}
	seed, err := identity.Owner(admin, password)
	if err != nil {
		return transport.Certificate{}, err
	}
	if err := vault.PrivateDir(p.Dir); err != nil {
		return transport.Certificate{}, err
	}
	if err := vault.PrivateDir(filepath.Dir(p.Key)); err != nil {
		return transport.Certificate{}, err
	}
	key, err := vault.ReadKey(p.Key)
	if errors.Is(err, os.ErrNotExist) {
		key = vault.RandomKey()
		err = vault.WriteNew(p.Key, key)
	}
	defer clear(key)
	if err != nil {
		return transport.Certificate{}, err
	}
	if err := store.Init(p.Database(), key, seed); err != nil {
		return transport.Certificate{}, err
	}
	db, err := store.Open(p.Database(), key)
	if err != nil {
		return transport.Certificate{}, err
	}
	defer db.Close()
	return p.EnsureCertificate(db, extra, false)
}

func (p Paths) Open() (*store.DB, error) {
	lock, err := lockDir(p.Dir, false)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if err := p.checkRotation(); err != nil {
		return nil, err
	}
	key, err := vault.ReadKey(p.Key)
	if err != nil {
		return nil, fmt.Errorf("read master key %s: %w", p.Key, err)
	}
	defer clear(key)
	return store.Open(p.Database(), key)
}

func (p Paths) EnsureCertificate(db *store.DB, extra []string, rotate bool) (transport.Certificate, error) {
	c, err := transport.Ensure(db, extra, rotate)
	if err != nil {
		return transport.Certificate{}, err
	}
	public, err := vault.ReadPrivate(p.Certificate(), 64<<10)
	if err == nil && bytes.Equal(public, c.Public) {
		return c, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return transport.Certificate{}, err
	}
	// The public PEM is a convenience for out-of-band trust distribution.
	// Treat the encrypted database as the source of truth.
	tmp, err := os.CreateTemp(p.Dir, ".cert-")
	if err != nil {
		return transport.Certificate{}, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := tmp.Write(c.Public); err != nil {
		return transport.Certificate{}, err
	}
	if err := tmp.Sync(); err != nil {
		return transport.Certificate{}, err
	}
	if err := tmp.Close(); err != nil {
		return transport.Certificate{}, err
	}
	if err := os.Rename(tmp.Name(), p.Certificate()); err != nil {
		return transport.Certificate{}, err
	}
	return c, vault.SyncDir(p.Dir)
}

func (p Paths) PublicCertificate() (transport.Certificate, error) {
	data, err := vault.ReadPrivate(p.Certificate(), 64<<10)
	if err != nil {
		return transport.Certificate{}, err
	}
	b, rest := pem.Decode(data)
	if b == nil || b.Type != "CERTIFICATE" || len(rest) != 0 {
		return transport.Certificate{}, errors.New("invalid public certificate")
	}
	return transport.Describe(b.Bytes)
}

// Backup writes a transactionally consistent, encrypted snapshot and does
// not copy the master key. The output path must not exist.
func Backup(db *store.DB, path string) error {
	if path == "" {
		return errors.New("missing backup output path")
	}
	if err := db.Verify(); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".portal-snapshot-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err := db.Snapshot(tmp); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		return err
	}
	if err := os.Remove(tmp.Name()); err != nil {
		return err
	}
	return vault.SyncDir(filepath.Dir(path))
}

// Restore authenticates a backup before publishing a new database. It never
// replaces a live installation or consumes the source backup.
func (p Paths) Restore(from string, extra []string) (transport.Certificate, error) {
	if err := p.checkRotation(); err != nil {
		return transport.Certificate{}, err
	}
	if from == "" {
		return transport.Certificate{}, errors.New("missing backup source")
	}
	if _, err := transport.ParseNames(strings.Join(extra, ",")); err != nil {
		return transport.Certificate{}, err
	}
	for _, name := range []string{p.Database(), p.Certificate()} {
		if _, err := os.Lstat(name); err == nil {
			return transport.Certificate{}, fmt.Errorf("%s: %w", name, store.ErrConflict)
		} else if !errors.Is(err, os.ErrNotExist) {
			return transport.Certificate{}, err
		}
	}
	key, err := vault.ReadKey(p.Key)
	if err != nil {
		return transport.Certificate{}, err
	}
	defer clear(key)
	src, err := store.OpenReadOnly(from, key)
	if err != nil {
		return transport.Certificate{}, fmt.Errorf("open snapshot: %w", err)
	}
	defer src.Close()
	if err := vault.PrivateDir(p.Dir); err != nil {
		return transport.Certificate{}, err
	}
	if err := Backup(src, p.Database()); err != nil {
		return transport.Certificate{}, err
	}
	db, err := store.Open(p.Database(), key)
	if err != nil {
		return transport.Certificate{}, err
	}
	defer db.Close()
	if err := db.Verify(); err != nil {
		return transport.Certificate{}, err
	}
	if err := db.Audit(store.Actor{Name: "local"}, "platform.restore", "", "ok"); err != nil {
		return transport.Certificate{}, err
	}
	return p.EnsureCertificate(db, extra, false)
}
