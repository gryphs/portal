package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"

	"portal/internal/store"
	"portal/internal/vault"
)

const journalPath = "/etc/portal/rollback.json"

var (
	ErrPending    = errors.New("interrupted service update: run portal rollback")
	ErrNoPrevious = errors.New("no previous managed installation is available")
	ErrInUse      = errors.New("another service management command is running")
	validBackupID = regexp.MustCompile(`^[A-Z2-7]{26}$`)
)

// A nil field preserves the existing setting. An explicitly empty value
// requests the documented default. Upgrade never changes settings implicitly.
type Changes struct {
	Bind, Networks, Clients, ProxyDomains *string
}

type ChangeResult struct {
	Changed bool
	Active  bool
	Version string
	Config  Config
}

// A private rollback record is published before any managed file changes.
// It binds both known sets of file digests, including the previous unit and
// an inert, root-only backup of the last binary. It contains no database,
// private key, SSH credential or password.
type transition struct {
	ID      string `json:"id"`
	Pending bool   `json:"pending"`
	Active  bool   `json:"active"`
	Before  record `json:"before"`
	After   record `json:"after"`
	Unit    string `json:"priorUnit"`
}

func (tr transition) backup() string { return "/etc/portal/.previous-" + tr.ID }

func (m Manager) lock() (*os.File, error) {
	if os.Geteuid() != m.uid {
		return nil, ErrRoot
	}
	dir := m.path("/etc/portal")
	if err := m.safeDir(dir); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrInUse
		}
		return nil, err
	}
	return f, nil
}

func (m Manager) activity(ctx context.Context) (bool, error) {
	state, err := m.control(ctx, "show", "--property=ActiveState", "--value", Name)
	if err != nil {
		return false, err
	}
	switch state {
	case "active":
		return true, nil
	case "inactive", "failed":
		return false, nil
	default:
		return false, fmt.Errorf("service state %q is not stable", state)
	}
}

func (m Manager) journal() (transition, error) {
	b, err := vault.ReadPrivate(m.path(journalPath), 128<<10)
	if errors.Is(err, os.ErrNotExist) {
		return transition{}, ErrNoPrevious
	}
	if err != nil {
		return transition{}, err
	}
	var tr transition
	if json.Unmarshal(b, &tr) != nil || !validBackupID.MatchString(tr.ID) || tr.Before.Format != 1 || tr.After.Format != 1 || tr.Before == tr.After {
		return transition{}, ErrForeign
	}
	if tr.Before.UnitSHA != unitDigest(tr.Unit) {
		return transition{}, ErrForeign
	}
	if err := m.verifyFile(tr.backup(), tr.Before.BinarySHA); err != nil {
		return transition{}, err
	}
	return tr, nil
}

func unitDigest(raw string) string {
	hash := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(hash[:])
}

func (m Manager) previousFor(current record) (*transition, error) {
	tr, err := m.journal()
	if errors.Is(err, ErrNoPrevious) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if tr.Pending {
		return nil, ErrPending
	}
	if tr.After != current {
		return nil, ErrForeign
	}
	return &tr, nil
}

func (m Manager) saveJournal(tr transition, replace bool) error {
	b, err := json.MarshalIndent(tr, "", "  ")
	if err != nil {
		return err
	}
	_, err = writeFile(m.path(journalPath), bytes.NewReader(b), 0600, replace)
	return err
}

func (m Manager) removeBackup(tr transition) error {
	if err := m.verifyFile(tr.backup(), tr.Before.BinarySHA); err != nil {
		return err
	}
	return os.Remove(m.path(tr.backup()))
}

func (m Manager) removeHistory(tr transition) error {
	stored, err := m.journal()
	if err != nil {
		return err
	}
	if stored != tr {
		return ErrForeign
	}
	if err := os.Remove(m.path(journalPath)); err != nil {
		return err
	}
	if err := m.removeBackup(tr); err != nil {
		return err
	}
	return vault.SyncDir(m.path("/etc/portal"))
}

func (m Manager) prepareChange(old, next record, active bool, previous *transition) (transition, error) {
	unit, err := os.ReadFile(m.path(Unit))
	if err != nil {
		return transition{}, err
	}
	if unitDigest(string(unit)) != old.UnitSHA {
		return transition{}, ErrForeign
	}
	backup := transition{ID: rand.Text(), Pending: true, Active: active, Before: old, After: next, Unit: string(unit)}
	src, err := os.Open(m.path(Binary))
	if err != nil {
		return transition{}, err
	}
	defer src.Close()
	sum, err := writeFile(m.path(backup.backup()), src, 0600, false)
	if err != nil {
		return transition{}, err
	}
	if sum != old.BinarySHA {
		return transition{}, ErrForeign
	}
	if err := m.saveJournal(backup, previous != nil); err != nil {
		// A directory sync can fail after publication. Keep the recovery
		// material whenever the journal may already name this backup.
		if stored, e := m.journal(); errors.Is(e, ErrNoPrevious) || e == nil && stored.ID != backup.ID {
			_ = m.removeBackup(backup)
		}
		return transition{}, err
	}
	return backup, nil
}

// Upgrade consumes an already running trusted Portal executable. Passing an
// empty path updates only the managed unit's configuration and preserves the
// installed binary. The original active/inactive state is retained.
func (m Manager) Upgrade(ctx context.Context, executable, version string, changes Changes) (ChangeResult, error) {
	var result ChangeResult
	lock, err := m.lock()
	if err != nil {
		return result, err
	}
	defer lock.Close()
	if err := m.checkIdentity(0, 0); err != nil {
		return result, err
	}
	old, err := m.readRecord(ctx)
	if err != nil {
		return result, err
	}
	previous, err := m.previousFor(old)
	if err != nil {
		return result, err
	}
	active, err := m.activity(ctx)
	if err != nil {
		return result, err
	}
	next := old
	if changes.Bind != nil {
		next.Config.Bind = *changes.Bind
	}
	if changes.Networks != nil {
		next.Config.Networks = *changes.Networks
	}
	if changes.Clients != nil {
		next.Config.Clients = *changes.Clients
	}
	if changes.ProxyDomains != nil {
		next.Config.ProxyDomains = *changes.ProxyDomains
	}
	unit, err := UnitContent(next.Config)
	if err != nil {
		return result, err
	}
	next.UnitSHA = unitDigest(unit)
	var src *os.File
	if executable != "" {
		src, err = os.Open(executable)
		if err != nil {
			return result, err
		}
		defer src.Close()
		fi, err := src.Stat()
		if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
			return result, ErrForeign
		}
		h := sha256.New()
		if _, err := io.Copy(h, src); err != nil {
			return result, err
		}
		if _, err := src.Seek(0, io.SeekStart); err != nil {
			return result, err
		}
		next.BinarySHA = hex.EncodeToString(h.Sum(nil))
		next.Version = version
	}
	result = ChangeResult{Version: next.Version, Config: next.Config, Active: active}
	if old == next {
		return result, nil
	}
	tr, err := m.prepareChange(old, next, active, previous)
	if err != nil {
		return result, err
	}
	err = m.apply(ctx, tr, src, unit)
	if err == nil {
		tr.Pending = false
		err = m.saveJournal(tr, true)
	}
	if err != nil {
		emergency, end := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
		defer end()
		if _, restoreErr := m.rollback(emergency, true); restoreErr != nil {
			return ChangeResult{}, errors.Join(err, ErrPending, restoreErr)
		}
		if previous != nil {
			if historyErr := m.saveJournal(*previous, false); historyErr != nil {
				return ChangeResult{}, errors.Join(err, fmt.Errorf("previous installation restored but rollback history unavailable: %w", historyErr))
			}
		}
		return ChangeResult{}, fmt.Errorf("change failed, previous installation restored: %w", err)
	}
	result.Changed = true
	if previous != nil {
		if err := m.removeBackup(*previous); err != nil {
			return result, fmt.Errorf("updated, unable to remove older backup: %w", err)
		}
	}
	return result, nil
}

func (m Manager) apply(ctx context.Context, tr transition, src *os.File, unit string) error {
	if _, err := m.control(ctx, "stop", Name); err != nil {
		return err
	}
	db, err := m.Paths().Open()
	if err != nil {
		return err
	}
	err = db.Verify()
	if err == nil {
		err = db.Audit(store.Actor{Name: "local"}, "service.update", tr.Before.Version+" → "+tr.After.Version, "started")
	}
	err = errors.Join(err, db.Close())
	if err != nil {
		return err
	}
	if tr.Before.BinarySHA != tr.After.BinarySHA {
		if err := m.verifyFile(Binary, tr.Before.BinarySHA); err != nil {
			return err
		}
		if _, err := writeFile(m.path(Binary), src, 0755, true); err != nil {
			return err
		}
	}
	if tr.Before.UnitSHA != tr.After.UnitSHA {
		if err := m.verifyFile(Unit, tr.Before.UnitSHA); err != nil {
			return err
		}
		if _, err := writeFile(m.path(Unit), strings.NewReader(unit), 0644, true); err != nil {
			return err
		}
	}
	if err := m.saveRecord(tr.After, true); err != nil {
		return err
	}
	return m.activate(ctx, tr.After, tr.Active)
}

func (m Manager) activate(ctx context.Context, expected record, active bool) error {
	if _, err := m.control(ctx, "daemon-reload"); err != nil {
		return err
	}
	got, err := m.readRecord(ctx)
	if err != nil {
		return err
	}
	if got != expected {
		return ErrForeign
	}
	if !active {
		return nil
	}
	if err := m.checkIdentity(0, 0); err != nil {
		return err
	}
	if _, err := m.control(ctx, "start", Name); err != nil {
		return err
	}
	return m.requireActive(ctx)
}

func (m Manager) Rollback(ctx context.Context) (ChangeResult, error) {
	lock, err := m.lock()
	if err != nil {
		return ChangeResult{}, err
	}
	defer lock.Close()
	return m.rollback(ctx, false)
}

func (m Manager) rollback(ctx context.Context, automatic bool) (ChangeResult, error) {
	var result ChangeResult
	tr, err := m.journal()
	if err != nil {
		return result, err
	}
	current, err := m.loadRecord(ctx)
	if err != nil {
		return result, err
	}
	if current != tr.After && (!tr.Pending || current != tr.Before) {
		return result, ErrForeign
	}
	// A crash can leave a mixture of the two known versions. No other hash
	// is ever acceptable, even for an automatic recovery.
	for name, pair := range map[string][2]string{Unit: {tr.Before.UnitSHA, tr.After.UnitSHA}, Binary: {tr.Before.BinarySHA, tr.After.BinarySHA}} {
		if m.verifyFile(name, pair[1]) != nil && (!tr.Pending || m.verifyFile(name, pair[0]) != nil) {
			return result, ErrForeign
		}
	}
	if !tr.Pending {
		if !automatic {
			tr.Active, err = m.activity(ctx)
			if err != nil {
				return result, err
			}
		}
		tr.Pending = true
		if err := m.saveJournal(tr, true); err != nil {
			return result, err
		}
	}
	if _, err := m.control(ctx, "stop", Name); err != nil {
		return result, err
	}
	if m.verifyFile(Binary, tr.Before.BinarySHA) != nil {
		backup, err := os.Open(m.path(tr.backup()))
		if err != nil {
			return result, err
		}
		defer backup.Close()
		if _, err := writeFile(m.path(Binary), backup, 0755, true); err != nil {
			return result, err
		}
	}
	if m.verifyFile(Unit, tr.Before.UnitSHA) != nil {
		if _, err := writeFile(m.path(Unit), strings.NewReader(tr.Unit), 0644, true); err != nil {
			return result, err
		}
	}
	if err := m.saveRecord(tr.Before, true); err != nil {
		return result, err
	}
	if tr.Active {
		if _, err := m.control(ctx, "reset-failed", Name); err != nil {
			return result, err
		}
	}
	if err := m.activate(ctx, tr.Before, tr.Active); err != nil {
		return result, err
	}
	result = ChangeResult{Changed: true, Version: tr.Before.Version, Config: tr.Before.Config, Active: tr.Active}
	return result, m.removeHistory(tr)
}
