package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"portal/internal/platform"
	"portal/internal/vault"
)

var (
	ErrRoot      = errors.New("service management requires root")
	ErrForeign   = errors.New("refusing to overwrite or remove unrecognized files or units")
	ErrSystemd   = errors.New("systemd 247 or newer is required for the managed service")
	ErrInstalled = errors.New("Portal is already installed")
)

type Manager struct {
	root    string
	uid     int
	control func(context.Context, ...string) (string, error)
}

type record struct {
	Format    int    `json:"format"`
	BinarySHA string `json:"binarySHA256"`
	UnitSHA   string `json:"unitSHA256"`
	Version   string `json:"version"`
	Config    Config `json:"config"`
}

func System() Manager {
	return Manager{root: "/", uid: 0, control: systemctl}
}

func systemctl(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 135*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "SYSTEMD_PAGER=cat", "SYSTEMD_COLORS=0"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("systemctl %s: %w (%s)", args[0], err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func (m Manager) path(name string) string { return filepath.Join(m.root, name) }
func (m Manager) Paths() platform.Paths   { return platform.Paths{Dir: m.path(Data), Key: m.path(Key)} }

func (m Manager) safeDir(p string) error {
	if !filepath.IsAbs(p) {
		return ErrForeign
	}
	f, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !f.IsDir() || f.Mode().Perm()&0022 != 0 || int(f.Sys().(*syscall.Stat_t).Uid) != m.uid {
		return fmt.Errorf("%s: %w", p, ErrForeign)
	}
	return nil
}

func requireAbsent(p string) error {
	_, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("%s: %w", p, ErrForeign)
}

func (m Manager) preflight(ctx context.Context) error {
	if os.Geteuid() != m.uid {
		return ErrRoot
	}
	ver, err := m.control(ctx, "--version")
	fields := strings.Fields(ver)
	if err != nil || len(fields) < 2 || fields[0] != "systemd" {
		return ErrSystemd
	}
	v, _ := strconv.Atoi(fields[1])
	if v < 247 {
		return ErrSystemd
	}
	for _, dir := range []string{"/usr/local/bin", "/etc/systemd/system", "/etc", "/var/lib"} {
		if err := m.safeDir(m.path(dir)); err != nil {
			return err
		}
	}
	return nil
}

func (m Manager) Prepare(ctx context.Context) error {
	if err := m.preflight(ctx); err != nil {
		return err
	}
	if _, err := os.Lstat(m.path(Manifest)); err == nil {
		return ErrInstalled
	}
	for _, p := range []string{Unit, Binary, Manifest, journalPath} {
		if err := requireAbsent(m.path(p)); err != nil {
			return err
		}
	}
	state, err := m.control(ctx, "show", "--property=LoadState", "--value", Name)
	if err != nil {
		return err
	}
	if state != "not-found" {
		return ErrForeign
	}
	if err := m.checkIdentity(0, 0); err != nil {
		return err
	}
	if err := vault.PrivateDir(m.path("/etc/portal")); err != nil {
		return err
	}
	if err := m.safeDir(m.path("/etc/portal")); err != nil {
		return err
	}
	// A retained DynamicUser state directory is a systemd-managed symlink.
	p := m.path(Data)
	fi, err := os.Lstat(p)
	if err == nil && fi.Mode()&os.ModeSymlink != 0 {
		target, err := filepath.EvalSymlinks(p)
		if err != nil || target != m.path("/var/lib/private/portal") {
			return ErrForeign
		}
		if err := m.safeDir(m.path("/var/lib/private")); err != nil {
			return err
		}
		fi, err = os.Stat(target)
		if err != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
			return ErrForeign
		}
	} else if err == nil {
		if err := m.safeDir(p); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// writeFile never truncates an existing inode. For new installations the
// atomic link also fails if another writer created the destination.
func writeFile(dest string, src io.Reader, mode os.FileMode, replace bool) (string, error) {
	dir := filepath.Dir(dest)
	tmp, err := os.CreateTemp(dir, ".portal-")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), src); err != nil {
		return "", err
	}
	if err := tmp.Chmod(mode); err != nil {
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if replace {
		err = os.Rename(tmp.Name(), dest)
	} else {
		err = os.Link(tmp.Name(), dest)
	}
	if err != nil {
		return "", err
	}
	if !replace {
		if err := os.Remove(tmp.Name()); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), vault.SyncDir(dir)
}

func (m Manager) verifyFile(name, want string) error {
	p := m.path(name)
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 || fi.Sys().(*syscall.Stat_t).Nlink != 1 || int(fi.Sys().(*syscall.Stat_t).Uid) != m.uid {
		return ErrForeign
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return fmt.Errorf("%s: %w", p, ErrForeign)
	}
	return nil
}

func (m Manager) loadRecord(ctx context.Context) (record, error) {
	if err := m.preflight(ctx); err != nil {
		return record{}, err
	}
	if err := m.safeDir(m.path("/etc/portal")); err != nil {
		return record{}, err
	}
	data, err := vault.ReadPrivate(m.path(Manifest), 64<<10)
	if err != nil {
		return record{}, err
	}
	var rec record
	if err := json.Unmarshal(data, &rec); err != nil || rec.Format != 1 {
		return record{}, ErrForeign
	}
	path, err := m.control(ctx, "show", "--property=FragmentPath", "--value", Name)
	if err != nil {
		return record{}, err
	}
	if path != m.path(Unit) {
		return record{}, ErrForeign
	}
	return rec, nil
}

func (m Manager) readRecord(ctx context.Context) (record, error) {
	rec, err := m.loadRecord(ctx)
	if err != nil {
		return record{}, err
	}
	if err := m.verifyFile(Binary, rec.BinarySHA); err != nil {
		return record{}, err
	}
	if err := m.verifyFile(Unit, rec.UnitSHA); err != nil {
		return record{}, err
	}
	return rec, nil
}

func (m Manager) saveRecord(r record, replace bool) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	_, err = writeFile(m.path(Manifest), bytes.NewReader(data), 0600, replace)
	return err
}

func (m Manager) Install(ctx context.Context, executable, version string, cfg Config) (retErr error) {
	unit, err := UnitContent(cfg)
	if err != nil {
		return err
	}
	if err := m.Prepare(ctx); err != nil {
		return err
	}
	lock, err := m.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	db, err := m.Paths().Open()
	if err != nil {
		return err
	}
	err = db.Verify()
	db.Close()
	if err != nil {
		return err
	}
	src, err := os.Open(executable)
	if err != nil {
		return err
	}
	defer src.Close()
	rec := record{Format: 1, Version: version, Config: cfg}
	rec.BinarySHA, err = writeFile(m.path(Binary), src, 0755, false)
	if err != nil {
		return err
	}
	defer func() {
		if retErr != nil && m.verifyFile(Binary, rec.BinarySHA) == nil {
			os.Remove(m.path(Binary))
		}
	}()
	rec.UnitSHA, err = writeFile(m.path(Unit), strings.NewReader(unit), 0644, false)
	if err != nil {
		return err
	}
	defer func() {
		if retErr != nil && m.verifyFile(Unit, rec.UnitSHA) == nil {
			os.Remove(m.path(Unit))
			m.control(ctx, "daemon-reload")
		}
	}()
	if err := m.saveRecord(rec, false); err != nil {
		return err
	}
	defer func() {
		if retErr != nil {
			os.Remove(m.path(Manifest))
		}
	}()
	if _, err := m.control(ctx, "daemon-reload"); err != nil {
		return err
	}
	_, err = m.control(ctx, "enable", "--now", Name)
	if err == nil {
		err = m.requireActive(ctx)
	}
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		m.control(cleanup, "disable", "--now", Name)
		return err
	}
	return nil
}

// Uninstall intentionally retains both encrypted state and its master key.
// The ownership manifest prevents a binary or service from another package
// being removed simply because it has the name "portal".
func (m Manager) Uninstall(ctx context.Context) error {
	lock, err := m.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	rec, err := m.readRecord(ctx)
	if err != nil {
		return err
	}
	previous, err := m.previousFor(rec)
	if err != nil {
		return err
	}
	if _, err := m.control(ctx, "disable", "--now", Name); err != nil {
		return err
	}
	if err := m.verifyFile(Binary, rec.BinarySHA); err != nil {
		return err
	}
	if err := m.verifyFile(Unit, rec.UnitSHA); err != nil {
		return err
	}
	if previous != nil {
		if err := m.removeHistory(*previous); err != nil {
			return err
		}
	}
	for _, name := range []string{Unit, Binary, Manifest} {
		if err := os.Remove(m.path(name)); err != nil {
			return err
		}
	}
	_, err = m.control(ctx, "daemon-reload")
	return err
}

// A failed Type=notify unit may be waiting in auto-restart even after
// enable --now exits successfully. Only report an active service as ready.
func (m Manager) requireActive(ctx context.Context) error {
	state, err := m.control(ctx, "is-active", Name)
	if err != nil {
		return err
	}
	if state != "active" {
		return fmt.Errorf("portal.service is %s, expected active", state)
	}
	return nil
}

func (m Manager) Manage(ctx context.Context, action string) (string, error) {
	switch action {
	case "start", "stop", "restart", "status":
	default:
		return "", errors.New("invalid service operation")
	}
	if action != "status" {
		lock, err := m.lock()
		if err != nil {
			return "", err
		}
		defer lock.Close()
		rec, err := m.readRecord(ctx)
		if err != nil {
			return "", err
		}
		if action != "stop" {
			if err := m.checkIdentity(0, 0); err != nil {
				return "", err
			}
			if _, err := m.previousFor(rec); err != nil {
				return "", err
			}
		}
	}
	out, err := m.control(ctx, action, Name, "--no-pager")
	if err == nil && (action == "start" || action == "restart") {
		err = m.requireActive(ctx)
	}
	return out, err
}
