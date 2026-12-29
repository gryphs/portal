package vault

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

var ErrPermissions = errors.New("private file or directory required (0700 directory, 0600 file)")

// PrivateDir refuses to silently change permissions on an existing path.
func PrivateDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("%s: %w", path, ErrPermissions)
	}
	return nil
}

func CheckFile(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Sys().(*syscall.Stat_t).Nlink > 1 {
		return fmt.Errorf("%s: %w", f.Name(), ErrPermissions)
	}
	return nil
}

func ReadPrivate(path string, limit int64) ([]byte, error) {
	return readPrivate(path, limit, false)
}

func readPrivate(path string, limit int64, serviceKey bool) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := CheckFile(f); err != nil {
		if !serviceKey || !isServiceCredential(f) {
			return nil, err
		}
	} else if serviceKey {
		st, err := f.Stat()
		if err != nil {
			return nil, err
		}
		mode := st.Mode().Perm()
		if int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || mode != 0600 && mode != 0400 {
			return nil, ErrPermissions
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		clear(data)
		return nil, errors.New("private file too large")
	}
	return data, nil
}

func ReadKey(path string) ([]byte, error) {
	k, err := readPrivate(path, KeySize, true)
	if err != nil {
		return nil, err
	}
	if len(k) != KeySize {
		clear(k)
		return nil, ErrKey
	}
	return k, nil
}

// WriteNew publishes only complete files and never replaces an existing key.
func WriteNew(path string, data []byte) error {
	root, err := OpenPrivateRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer root.Close()
	return WriteNewAt(root, filepath.Base(path), data)
}

// OpenPrivateRoot anchors future writes to the same checked directory,
// including when a parent path is renamed during a long offline operation.
func OpenPrivateRoot(dir string) (*os.Root, error) {
	before, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !before.IsDir() || before.Mode().Perm()&0077 != 0 || int(before.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, ErrPermissions
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(before, actual) {
		root.Close()
		return nil, ErrPermissions
	}
	return root, nil
}

func WriteNewAt(root *os.Root, name string, data []byte) error {
	return PublishAt(root, name, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// PublishAt binds temporary creation and no-replace publication to the same
// open directory. A crash cannot leave a published key with a second link.
func PublishAt(root *os.Root, name string, write func(io.Writer) error) error {
	if !filepath.IsLocal(name) || filepath.Base(name) != name || name == "." {
		return ErrPermissions
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	st, err := dir.Stat()
	if err != nil || st.Mode().Perm()&0077 != 0 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return ErrPermissions
	}
	tmpName := ".portal-" + rand.Text()
	tmp, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmpName)
	defer tmp.Close()
	if err := write(tmp); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := unix.Renameat2(int(dir.Fd()), tmpName, int(dir.Fd()), name, unix.RENAME_NOREPLACE); err != nil {
		return &os.PathError{Op: "publish", Path: filepath.Join(root.Name(), name), Err: err}
	}
	return dir.Sync()
}

func SyncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
