package sshtest

import (
	"os"
	"sync"

	"github.com/pkg/sftp"
)

// Files keeps every test node in memory. The upstream example server
// acknowledges chmod without updating the mode. Layer real mode changes
// on its stable in-memory FileInfo identities, including across renames.
func Files() sftp.Handlers {
	h := sftp.InMemHandler()
	m := &modeFS{
		PosixRenameFileCmder: h.FileCmd.(sftp.PosixRenameFileCmder),
		files:                h.FileList.(sftp.LstatFileLister),
		modes:                make(map[os.FileInfo]os.FileMode),
	}
	h.FileCmd, h.FileList = m, m
	return h
}

type modeFS struct {
	sftp.PosixRenameFileCmder
	files sftp.LstatFileLister
	mu    sync.RWMutex
	modes map[os.FileInfo]os.FileMode
}

func (m *modeFS) Filecmd(r *sftp.Request) error {
	if r.Method != "Setstat" || !r.AttrFlags().Permissions {
		return m.PosixRenameFileCmder.Filecmd(r)
	}
	list, err := m.files.Filelist(sftp.NewRequest("Stat", r.Filepath))
	if err != nil {
		return err
	}
	var f [1]os.FileInfo
	if n, err := list.ListAt(f[:], 0); n != 1 {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.modes[f[0]] = f[0].Mode().Type() | (r.Attributes().FileMode() &^ os.ModeType)
	return nil
}

func (m *modeFS) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	l, err := m.files.Filelist(r)
	return modeList{l, m}, err
}

func (m *modeFS) Lstat(r *sftp.Request) (sftp.ListerAt, error) {
	l, err := m.files.Lstat(r)
	return modeList{l, m}, err
}

func (m *modeFS) Readlink(name string) (string, error) {
	return m.files.(sftp.ReadlinkFileLister).Readlink(name)
}

type modeList struct {
	sftp.ListerAt
	fs *modeFS
}

func (l modeList) ListAt(files []os.FileInfo, offset int64) (int, error) {
	n, err := l.ListerAt.ListAt(files, offset)
	l.fs.mu.RLock()
	defer l.fs.mu.RUnlock()
	for i, f := range files[:n] {
		if mode, ok := l.fs.modes[f]; ok {
			files[i] = modeInfo{f, mode}
		}
	}
	return n, err
}

type modeInfo struct {
	os.FileInfo
	mode os.FileMode
}

func (i modeInfo) Mode() os.FileMode { return i.mode }
