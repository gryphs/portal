package vault

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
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
	if err := CheckFile(f); err != nil && !(serviceKey && isServiceCredential(f)) {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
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
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".portal-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := tmp.Write(data); err != nil {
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
	return SyncDir(dir)
}

func SyncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
