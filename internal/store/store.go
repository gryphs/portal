// Package store keeps the application's state in a transactional encrypted
// bbolt database. Only bucket names, opaque record IDs and sizes are public.
package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	bolt "go.etcd.io/bbolt"

	"portal/internal/vault"
)

type Bucket string

const (
	Users       Bucket = "users"
	Hosts       Bucket = "hosts"
	Credentials Bucket = "credentials"
	Settings    Bucket = "settings"
	audit       Bucket = "audit"
	meta        Bucket = "meta"
)

var (
	ErrNotFound = errors.New("record not found")
	ErrConflict = errors.New("record changed or already exists")
	ErrSchema   = errors.New("unknown or incomplete database format")
	allBuckets  = []Bucket{Users, Hosts, Credentials, Settings, audit, meta}
	header      = []byte("portal-key-v1")
)

type DB struct {
	raw  *bolt.DB
	keys *vault.Vault
}

type Tx struct {
	raw  *bolt.Tx
	keys *vault.Vault
}

// Init builds the initial state off to the side. A failed initialization
// cannot publish an ownerless database or clobber an existing instance.
func Init(path string, key []byte, seed func(*Tx) error) error {
	return initialize(path, key, nil, seed)
}

func initialize(path string, key []byte, previous *vault.Vault, seed func(*Tx) error) error {
	dir := filepath.Dir(path)
	if err := vault.PrivateDir(dir); err != nil {
		return err
	}
	master, err := vault.Derive(key, "master")
	if err != nil {
		return err
	}
	keys, envelope, err := master.NewData(header, previous)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".init-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Close(); err != nil {
		return err
	}
	db, err := openFile(f.Name(), true, false)
	if err != nil {
		return err
	}
	err = db.Update(func(raw *bolt.Tx) error {
		for _, name := range allBuckets {
			if _, err := raw.CreateBucket([]byte(name)); err != nil {
				return err
			}
		}
		if err := raw.Bucket([]byte(meta)).Put(header, envelope); err != nil {
			return err
		}
		tx := &Tx{raw, keys}
		if err := tx.Put(meta, "chain", chain{}); err != nil {
			return err
		}
		if seed != nil {
			return seed(tx)
		}
		return nil
	})
	closeErr := db.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := os.Link(f.Name(), path); err != nil {
		return err
	}
	if err := os.Remove(f.Name()); err != nil {
		return err
	}
	return vault.SyncDir(dir)
}

func openFile(path string, allowEmpty, readOnly bool) (*bolt.DB, error) {
	return bolt.Open(path, 0600, &bolt.Options{
		Timeout: time.Second, ReadOnly: readOnly,
		OpenFile: func(path string, flag int, mode os.FileMode) (*os.File, error) {
			f, err := os.OpenFile(path, flag&^os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, mode)
			if err != nil {
				return nil, err
			}
			if err := vault.CheckFile(f); err != nil {
				f.Close()
				return nil, err
			}
			if fi, err := f.Stat(); err != nil || (!allowEmpty && fi.Size() == 0) {
				f.Close()
				return nil, ErrSchema
			}
			return f, nil
		},
	})
}

func Open(path string, key []byte) (*DB, error) {
	return open(path, key, false)
}

// OpenReadOnly never modifies a backup while verifying or restoring it.
func OpenReadOnly(path string, key []byte) (*DB, error) {
	return open(path, key, true)
}

func open(path string, key []byte, readOnly bool) (*DB, error) {
	master, err := vault.Derive(key, "master")
	if err != nil {
		return nil, err
	}
	db, err := openFile(path, false, readOnly)
	if err != nil {
		return nil, err
	}
	out := &DB{raw: db}
	err = db.View(func(tx *bolt.Tx) error {
		for _, name := range allBuckets {
			if tx.Bucket([]byte(name)) == nil {
				return ErrSchema
			}
		}
		var err error
		out.keys, err = master.OpenData(tx.Bucket([]byte(meta)).Get(header), header)
		return err
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return out, nil
}

func (db *DB) Close() error { return db.raw.Close() }

func (db *DB) View(fn func(*Tx) error) error {
	return db.raw.View(func(raw *bolt.Tx) error { return fn(&Tx{raw, db.keys}) })
}

func (db *DB) Update(fn func(*Tx) error) error {
	return db.raw.Update(func(raw *bolt.Tx) error { return fn(&Tx{raw, db.keys}) })
}

func (db *DB) Snapshot(w io.Writer) error {
	return db.raw.View(func(tx *bolt.Tx) error {
		_, err := tx.WriteTo(w)
		return err
	})
}

func binding(b Bucket, id string) []byte {
	return []byte("portal/v1/" + string(b) + "/" + id)
}

func (tx *Tx) Put(b Bucket, id string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	defer clear(data)
	return tx.raw.Bucket([]byte(b)).Put([]byte(id), tx.keys.Seal(data, binding(b, id)))
}

func (tx *Tx) Delete(b Bucket, id string) error {
	bucket := tx.raw.Bucket([]byte(b))
	if bucket.Get([]byte(id)) == nil {
		return ErrNotFound
	}
	return bucket.Delete([]byte(id))
}

func (tx *Tx) Has(b Bucket, id string) bool {
	return tx.raw.Bucket([]byte(b)).Get([]byte(id)) != nil
}

func Get[T any](tx *Tx, b Bucket, id string) (T, error) {
	data := tx.raw.Bucket([]byte(b)).Get([]byte(id))
	if data == nil {
		var zero T
		return zero, ErrNotFound
	}
	return decode[T](tx, b, id, data)
}

func decode[T any](tx *Tx, b Bucket, id string, data []byte) (T, error) {
	var v T
	plain, err := tx.keys.Open(data, binding(b, id))
	if err != nil {
		return v, err
	}
	defer clear(plain)
	if err := json.Unmarshal(plain, &v); err != nil {
		return v, fmt.Errorf("%s: %w", b, ErrSchema)
	}
	return v, nil
}

func All[T any](tx *Tx, b Bucket) ([]T, error) {
	items := make([]T, 0)
	err := tx.raw.Bucket([]byte(b)).ForEach(func(k, v []byte) error {
		item, err := decode[T](tx, b, string(k), v)
		if err != nil {
			return err
		}
		items = append(items, item)
		return nil
	})
	return items, err
}

func Read[T any](db *DB, b Bucket, id string) (T, error) {
	var result T
	err := db.View(func(tx *Tx) error {
		var err error
		result, err = Get[T](tx, b, id)
		return err
	})
	return result, err
}

func List[T any](db *DB, b Bucket) ([]T, error) {
	var result []T
	err := db.View(func(tx *Tx) error {
		var err error
		result, err = All[T](tx, b)
		return err
	})
	return result, err
}

// Verify reads every authenticated record and validates the retained audit
// chain. This cannot detect a rollback of the entire storage volume.
func (db *DB) Verify() error {
	_, err := db.Inspect(context.Background(), nil)
	return err
}

// Inspect authenticates the data, audit chain and optional externally
// retained checkpoint against the same immutable read transaction.
func (db *DB) Inspect(ctx context.Context, reference *Checkpoint) (AuditReport, error) {
	var report AuditReport
	err := db.View(func(tx *Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, b := range allBuckets {
			if b == audit {
				continue
			}
			if err := tx.raw.Bucket([]byte(b)).ForEach(func(k, v []byte) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				if b == meta && bytes.Equal(k, header) {
					return nil
				}
				_, err := decode[json.RawMessage](tx, b, string(k), v)
				return err
			}); err != nil {
				return err
			}
		}
		if err := tx.verifyAudit(ctx); err != nil {
			return err
		}
		var err error
		report, err = tx.report(reference)
		return err
	})
	return report, err
}
