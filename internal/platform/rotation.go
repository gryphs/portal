package platform

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"golang.org/x/sys/unix"
	"portal/internal/store"
	"portal/internal/vault"
)

var (
	ErrRotationPending  = errors.New("key rotation pending: run rotate-key --resume")
	ErrRotationMismatch = errors.New("unexpected rotation state: files have not been replaced")
	rotationID          = regexp.MustCompile(`^[A-Z2-7]{26}$`)
)

// A durable receipt gates every normal open until both renames have been
// synced. It never contains an arbitrary path or a secret. The new master
// key authenticates both possible states of each file.
type rotation struct {
	ID             string
	OldKey, NewKey string
	OldDB, NewDB   string
	Signature      string
}

func (p Paths) receipt() string            { return filepath.Join(p.Dir, ".portal-rotation") }
func (p Paths) stagedDB(id string) string  { return filepath.Join(p.Dir, ".portal-next-"+id+".db") }
func (p Paths) stagedKey(id string) string { return p.Key + ".next-" + id }

func (p Paths) checkRotation() error {
	_, err := os.Lstat(p.receipt())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return ErrRotationPending
}

func (r rotation) sign(key []byte) (string, error) {
	v, err := vault.Derive(key, "rotation-receipt")
	if err != nil {
		return "", err
	}
	r.Signature = ""
	data, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	return v.MAC(data), nil
}

func keyID(key []byte) string {
	id := sha256.Sum256(key)
	return hex.EncodeToString(id[:])
}

func fileID(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if err := vault.CheckFile(f); err != nil {
		return "", err
	}
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

func privateOwner(dir string) (os.FileInfo, error) {
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() || fi.Mode().Perm()&0077 != 0 || int(fi.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, vault.ErrPermissions
	}
	return fi, nil
}

func lockDir(dir string, exclusive bool) (*os.File, error) {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	mode := syscall.LOCK_SH
	if exclusive {
		mode = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(f.Fd()), mode|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("instance maintenance in progress: %w", err)
	}
	return f, nil
}

// Rotate is an offline operation. Both folders may be on separate volumes.
// Readers lock the data directory until bbolt has acquired its own file lock.
// A systemd installation also uses the key directory for service management.
func (p Paths) Rotate(previous string, resume bool) error {
	if resume != (previous == "") {
		return errors.New("use either --old-key-out or --resume")
	}
	keyDir := filepath.Dir(p.Key)
	keyInfo, err := privateOwner(keyDir)
	if err != nil {
		return err
	}
	p.Dir, err = filepath.EvalSymlinks(p.Dir)
	if err != nil {
		return err
	}
	dataInfo, err := os.Stat(p.Dir)
	if err != nil {
		return err
	}
	if !dataInfo.IsDir() || dataInfo.Mode().Perm()&0077 != 0 {
		return vault.ErrPermissions
	}
	lock, err := lockDir(keyDir, true)
	if err != nil {
		return err
	}
	defer lock.Close()
	if !os.SameFile(dataInfo, keyInfo) {
		lock, err := lockDir(p.Dir, true)
		if err != nil {
			return err
		}
		defer lock.Close()
	}
	if !resume {
		if err := p.checkRotation(); err != nil {
			return err
		}
		if err := p.prepareRotation(previous); err != nil {
			return err
		}
	}
	return p.finishRotation()
}

func authenticate(path string, key []byte) error {
	db, err := store.OpenReadOnly(path, key)
	if err != nil {
		return err
	}
	defer db.Close()
	return db.Verify()
}

// retiredKeyDir checks the actual directory and its ancestors, not a string
// prefix. Ancestor symlinks are resolved before walking towards the root.
func (p Paths) retiredKeyDir(previous string) (*os.Root, error) {
	dir, err := filepath.Abs(filepath.Dir(previous))
	if err != nil {
		return nil, err
	}
	root, err := vault.OpenPrivateRoot(dir)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			root.Close()
		}
	}()
	name := filepath.Base(previous)
	if _, err := root.Lstat(name); err == nil {
		return nil, os.ErrExist
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	actual, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	data, err := os.Stat(p.Dir)
	if err != nil {
		return nil, err
	}
	// A managed instance keeps its control files beside the active key. Never
	// let a retired key occupy a reserved manifest or rollback name.
	if name == "installation.json" || name == "rollback.json" {
		keyDir, err := os.Stat(filepath.Dir(p.Key))
		if err != nil {
			return nil, err
		}
		if os.SameFile(actual, keyDir) {
			return nil, vault.ErrPermissions
		}
	}
	for current := canonical; ; current = filepath.Dir(current) {
		info, err := os.Stat(current)
		if err != nil {
			return nil, err
		}
		if current == canonical && !os.SameFile(actual, info) {
			return nil, vault.ErrPermissions
		}
		if os.SameFile(data, info) {
			return nil, errors.New("keep old master key outside the data directory tree")
		}
		if filepath.Dir(current) == current {
			break
		}
	}
	ok = true
	return root, nil
}

func (p Paths) prepareRotation(previous string) error {
	backup, err := p.retiredKeyDir(previous)
	if err != nil {
		return err
	}
	defer backup.Close()
	old, err := vault.ReadKey(p.Key)
	if err != nil {
		return err
	}
	defer clear(old)
	src, err := store.OpenReadOnly(p.Database(), old)
	if err != nil {
		return err
	}
	defer src.Close()
	next := vault.RandomKey()
	defer clear(next)
	r := rotation{ID: rand.Text(), OldKey: keyID(old), NewKey: keyID(next)}
	dbFile, keyFile := p.stagedDB(r.ID), p.stagedKey(r.ID)
	if err := src.RotateTo(dbFile, next); err != nil {
		return err
	}
	// Once the receipt is visible, retain both staged files even if fsync
	// fails. Only --resume may finish the recorded transition.
	published := false
	defer func() {
		if !published {
			os.Remove(dbFile)
		}
	}()
	if err := authenticate(dbFile, next); err != nil {
		return err
	}
	if err := preserveOwner(p.Database(), dbFile); err != nil {
		return err
	}
	if r.OldDB, err = fileID(p.Database()); err != nil {
		return err
	}
	if r.NewDB, err = fileID(dbFile); err != nil {
		return err
	}
	if r.Signature, err = r.sign(next); err != nil {
		return err
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := vault.WriteNew(keyFile, next); err != nil {
		return err
	}
	defer func() {
		if !published {
			os.Remove(keyFile)
		}
	}()
	if err := vault.WriteNewAt(backup, filepath.Base(previous), old); err != nil {
		return err
	}
	f, err := os.CreateTemp(p.Dir, ".rotation-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := unix.Renameat2(unix.AT_FDCWD, f.Name(), unix.AT_FDCWD, p.receipt(), unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	published = true
	return vault.SyncDir(p.Dir)
}

// Preserve systemd StateDirectory ownership across the atomic file swap.
func preserveOwner(from, to string) error {
	st, err := os.Lstat(from)
	if err != nil {
		return err
	}
	owner := st.Sys().(*syscall.Stat_t)
	f, err := os.OpenFile(to, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := vault.CheckFile(f); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		if err := f.Chown(int(owner.Uid), int(owner.Gid)); err != nil {
			return err
		}
	}
	return f.Sync()
}

func (p Paths) finishRotation() error {
	data, err := vault.ReadPrivate(p.receipt(), 2048)
	if err != nil {
		return err
	}
	var r rotation
	if json.Unmarshal(data, &r) != nil || !rotationID.MatchString(r.ID) {
		return ErrRotationMismatch
	}
	live, err := vault.ReadKey(p.Key)
	if err != nil {
		return err
	}
	defer clear(live)
	current := keyID(live)
	next := live
	if current == r.OldKey {
		next, err = vault.ReadKey(p.stagedKey(r.ID))
		if err != nil {
			return err
		}
		defer clear(next)
	}
	mac, err := r.sign(next)
	if err != nil || keyID(next) != r.NewKey || !hmac.Equal([]byte(r.Signature), []byte(mac)) {
		return ErrRotationMismatch
	}
	digest, err := fileID(p.Database())
	if err != nil {
		return err
	}
	if digest == r.OldDB && current == r.OldKey {
		staged := p.stagedDB(r.ID)
		if id, err := fileID(staged); err != nil || id != r.NewDB {
			return ErrRotationMismatch
		}
		if err := authenticate(staged, next); err != nil {
			return err
		}
		if err := os.Rename(staged, p.Database()); err != nil {
			return err
		}
	} else if digest != r.NewDB {
		return ErrRotationMismatch
	}
	if err := vault.SyncDir(p.Dir); err != nil {
		return err
	}
	if err := authenticate(p.Database(), next); err != nil {
		return err
	}
	if current == r.OldKey {
		if err := os.Rename(p.stagedKey(r.ID), p.Key); err != nil {
			return err
		}
	}
	if err := vault.SyncDir(filepath.Dir(p.Key)); err != nil {
		return err
	}
	installed, err := vault.ReadKey(p.Key)
	if err != nil {
		return err
	}
	defer clear(installed)
	if keyID(installed) != r.NewKey {
		return ErrRotationMismatch
	}
	if err := os.Remove(p.receipt()); err != nil {
		return err
	}
	return vault.SyncDir(p.Dir)
}
