package linux

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pkg/sftp"
)

const (
	MaxEdit       = 1 << 20
	MaxTransfer   = 512 << 20
	ProtocolLimit = 12 << 20
	MaxList       = 10000
)

var (
	ErrBinary        = errors.New("file is not UTF-8 text")
	ErrTooLarge      = errors.New("file or directory exceeds limit")
	ErrExists        = errors.New("remote item already exists")
	ErrFileOperation = errors.New("remote file operation failed")
	ErrSpecialMode   = fmt.Errorf("%w: special permission bits", ErrProtected)
	ErrAttributes    = fmt.Errorf("%w: unverified SFTP attributes", ErrProtected)
	validMode        = regexp.MustCompile(`^[0-7]{3}$`)
)

type FileInfo struct {
	Name        string    `json:"name"`
	Path        string    `json:"path"`
	Kind        string    `json:"kind"`
	Size        int64     `json:"size"`
	Modified    time.Time `json:"modified"`
	Mode        string    `json:"mode"`
	SpecialMode bool      `json:"specialMode"`
	Permissions string    `json:"permissions"`
	UID         uint32    `json:"uid"`
	GID         uint32    `json:"gid"`
	Version     string    `json:"version"`
}

type Directory struct {
	Path    string     `json:"path"`
	Items   []FileInfo `json:"items"`
	Skipped int        `json:"skipped"`
}

type TextFile struct {
	FileInfo
	Content string `json:"content"`
	Digest  string `json:"digest"`
}

func fileInfo(p string, fi os.FileInfo) FileInfo {
	out := FileInfo{Name: path.Base(p), Path: p, Size: fi.Size(), Modified: fi.ModTime().UTC(), Mode: fmt.Sprintf("%03o", fi.Mode().Perm()), Permissions: fi.Mode().String()}
	var special int
	if fi.Mode()&os.ModeSetuid != 0 {
		special |= 4
	}
	if fi.Mode()&os.ModeSetgid != 0 {
		special |= 2
	}
	if fi.Mode()&os.ModeSticky != 0 {
		special |= 1
	}
	if special != 0 {
		out.SpecialMode = true
		out.Mode = strconv.Itoa(special) + out.Mode
	}
	switch {
	case fi.IsDir():
		out.Kind = "dir"
	case fi.Mode().IsRegular():
		out.Kind = "file"
	case fi.Mode()&os.ModeSymlink != 0:
		out.Kind = "link"
	default:
		out.Kind = "special"
	}
	if raw, ok := fi.Sys().(*sftp.FileStat); ok {
		out.UID = raw.UID
		out.GID = raw.GID
	}
	out.Version = digest([]byte(fmt.Sprintf("%s\x00%d\x00%d\x00%d\x00%d\x00%d", p, fi.Size(), fi.ModTime().UnixNano(), fi.Mode(), out.UID, out.GID)))
	return out
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func fileErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, os.ErrNotExist):
		return ErrMissing
	case errors.Is(err, os.ErrPermission):
		return ErrPermission
	case errors.Is(err, os.ErrExist):
		return ErrExists
	default:
		return ErrFileOperation
	}
}

// Losing the acknowledgement to a final SFTP operation is different
// from a negative status reply. Do not encourage retrying a possible write.
func mutationReply(err error) error {
	var status *sftp.StatusError
	if errors.Is(err, sftp.ErrSSHFxConnectionLost) || errors.Is(err, sftp.ErrSSHFxNoConnection) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) ||
		errors.As(err, &status) && (status.FxCode() == sftp.ErrSSHFxConnectionLost || status.FxCode() == sftp.ErrSSHFxNoConnection) {
		return ErrUncertain
	}
	return fileErr(err)
}

const permissionBits = os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky

func verifyMode(fi os.FileInfo, err error, want os.FileMode) error {
	if err != nil {
		return ErrUncertain
	}
	if fi.Mode()&(permissionBits|os.ModeType) != want {
		return ErrPartial
	}
	return nil
}

func DirectoryList(ctx context.Context, c *sftp.Client, p string) (Directory, error) {
	if !ValidPath(p) {
		return Directory{}, ErrInput
	}
	files, err := c.ReadDirContext(ctx, p)
	if err != nil {
		return Directory{}, fileErr(err)
	}
	if len(files) > MaxList {
		return Directory{}, ErrTooLarge
	}
	out := Directory{Path: p, Items: make([]FileInfo, 0, len(files))}
	for _, fi := range files {
		name := fi.Name()
		full := path.Join(p, name)
		if name == "" || name == "." || name == ".." || strings.Contains(name, "/") || !ValidPath(full) {
			out.Skipped++
			continue
		}
		out.Items = append(out.Items, fileInfo(full, fi))
	}
	sort.Slice(out.Items, func(i, j int) bool {
		a, b := out.Items[i], out.Items[j]
		if (a.Kind == "dir") != (b.Kind == "dir") {
			return a.Kind == "dir"
		}
		return a.Name < b.Name
	})
	return out, nil
}

func openRegular(c *sftp.Client, p string, maxBytes int64) (*sftp.File, FileInfo, error) {
	if !scanAllowed(p) {
		return nil, FileInfo{}, ErrInput
	}
	fi, err := checkedStat(c, p)
	if err != nil {
		return nil, FileInfo{}, err
	}
	if !fi.Mode().IsRegular() {
		return nil, FileInfo{}, ErrProtected
	}
	if fi.Size() < 0 || fi.Size() > maxBytes {
		return nil, FileInfo{}, ErrTooLarge
	}
	f, err := c.Open(p)
	if err != nil {
		return nil, FileInfo{}, fileErr(err)
	}
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || fileInfo(p, opened).Version != fileInfo(p, fi).Version {
		f.Close()
		return nil, FileInfo{}, ErrChanged
	}
	return f, fileInfo(p, opened), nil
}

func Download(c *sftp.Client, p string, write func(FileInfo, io.Reader) error) error {
	f, info, err := openRegular(c, p, MaxTransfer)
	if err != nil {
		return err
	}
	defer f.Close()
	return write(info, downloadStream{&io.LimitedReader{R: f, N: info.Size}})
}

// The standard io.Copy uses a 32 KiB buffer, which results in a single
// SFTP request per network round trip. Read up to eight packets together
// while still enforcing the size observed at open, even if the file grows.
type downloadStream struct{ *io.LimitedReader }

func (d downloadStream) WriteTo(w io.Writer) (int64, error) {
	if d.N <= 0 {
		return 0, nil
	}
	buf := make([]byte, min(int64(transferBlock), d.N))
	defer clear(buf)
	// An HTTP response may implement io.ReaderFrom with a smaller buffer.
	// Hide that optimization, as well as the unbounded sftp.File.WriteTo.
	return io.CopyBuffer(struct{ io.Writer }{w}, d.LimitedReader, buf)
}

func ReadText(c *sftp.Client, p string) (TextFile, error) {
	f, info, err := openRegular(c, p, MaxEdit)
	if err != nil {
		return TextFile{}, err
	}
	defer f.Close()
	// The size has already been checked against MaxEdit. A single large
	// buffer lets the SFTP client pipeline packet reads, including a final
	// byte to detect growth since FSTAT.
	b := make([]byte, info.Size+1)
	defer clear(b)
	n, err := io.ReadFull(f, b)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return TextFile{}, fileErr(err)
	}
	if int64(n) != info.Size {
		return TextFile{}, ErrChanged
	}
	b = b[:n]
	if bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b) {
		return TextFile{}, ErrBinary
	}
	return TextFile{FileInfo: info, Content: string(b), Digest: digest(b)}, nil
}

func mutable(p string) bool {
	return p != "/" && scanAllowed(p) && !slices.Contains([]string{
		"/bin", "/boot", "/etc", "/home", "/lib", "/lib32", "/lib64", "/media", "/mnt", "/opt", "/root", "/run", "/sbin", "/srv", "/tmp", "/usr", "/var",
	}, p)
}

type FileChange struct {
	Action  string `json:"action"`
	Path    string `json:"path"`
	Target  string `json:"target,omitempty"`
	Mode    string `json:"mode,omitempty"`
	Version string `json:"version,omitempty"`
	Digest  string `json:"digest,omitempty"`
	Content string `json:"content,omitempty"`
}

func (a FileChange) Validate() error {
	if !mutable(a.Path) {
		return ErrProtected
	}
	if a.Action != "rename" && a.Target != "" || a.Action != "chmod" && a.Mode != "" ||
		a.Action != "edit" && a.Digest != "" || a.Action != "edit" && a.Action != "create" && a.Content != "" {
		return ErrInput
	}
	switch a.Action {
	case "mkdir", "create":
		if a.Version != "" {
			return ErrInput
		}
	case "rename", "chmod", "delete", "edit":
		if !IsSHA256(a.Version) {
			return ErrInput
		}
	default:
		return ErrInput
	}
	if a.Action == "rename" && (!mutable(a.Target) || a.Target == a.Path) {
		return ErrInput
	}
	if a.Action == "chmod" && !validMode.MatchString(a.Mode) {
		return ErrInput
	}
	if a.Action == "edit" && !IsSHA256(a.Digest) {
		return ErrInput
	}
	if len(a.Content) > MaxEdit {
		return ErrTooLarge
	}
	if strings.ContainsRune(a.Content, 0) || !utf8.ValidString(a.Content) {
		return ErrBinary
	}
	return nil
}

// Ask the server for the physical parent at the same time as LSTAT, so an
// alias cannot silently redirect content access or writes. The leaf
// itself may be a symlink being renamed or removed. SFTP v3 cannot lock
// the path against concurrent replacement by another client.
func checkedStat(c *sftp.Client, p string) (os.FileInfo, error) {
	var checked chan error
	if dir := path.Dir(p); dir != "/" {
		checked = make(chan error, 1)
		go func() {
			physical, err := c.RealPath(dir)
			if errors.Is(err, os.ErrNotExist) {
				// Only the leaf may be absent. A missing parent must not
				// satisfy absent() even if LSTAT also returned ENOENT.
				checked <- ErrChanged
			} else if err != nil {
				checked <- fileErr(err)
			} else if physical != dir {
				checked <- ErrProtected
			} else {
				checked <- nil
			}
		}()
	}
	fi, err := c.Lstat(p)
	if checked != nil {
		if parentErr := <-checked; parentErr != nil {
			return nil, parentErr
		}
	}
	return fi, fileErr(err)
}

func absent(c *sftp.Client, p string) error {
	if !mutable(p) {
		return ErrProtected
	}
	_, err := checkedStat(c, p)
	if errors.Is(err, ErrMissing) {
		return nil
	}
	if err == nil {
		return ErrExists
	}
	return err
}

// InspectFileChange is read-only. Repeat these checks on the write lease,
// even when the caller already obtained a preview.
func InspectFileChange(c *sftp.Client, a FileChange) (FileInfo, error) {
	if err := a.Validate(); err != nil {
		return FileInfo{}, err
	}
	switch a.Action {
	case "mkdir", "create":
		return FileInfo{}, absent(c, a.Path)
	case "rename":
		if err := absent(c, a.Target); err != nil {
			return FileInfo{}, err
		}
	}
	fi, err := checkedStat(c, a.Path)
	if err != nil {
		return FileInfo{}, err
	}
	info := fileInfo(a.Path, fi)
	if info.Version != a.Version {
		return FileInfo{}, ErrChanged
	}
	if info.Kind == "special" || a.Action == "chmod" && info.Kind == "link" || a.Action == "edit" && info.Kind != "file" {
		return FileInfo{}, ErrProtected
	}
	if (a.Action == "chmod" || a.Action == "edit") && info.SpecialMode {
		return FileInfo{}, ErrSpecialMode
	}
	if a.Action == "edit" {
		if _, ok := c.HasExtension("posix-rename@openssh.com"); !ok {
			return FileInfo{}, ErrUnsupported
		}
	}
	return info, nil
}

// ChangeFile never intentionally follows final symlinks for writes, deletes
// recursively, or falls back to in-place truncation without atomic rename.
func ChangeFile(c *sftp.Client, a FileChange) error {
	info, err := InspectFileChange(c, a)
	if err != nil {
		return err
	}
	switch a.Action {
	case "mkdir":
		if err := c.Mkdir(a.Path); err != nil {
			return mutationReply(err)
		}
		// Check the newly created leaf before a path-based SETSTAT. Do not
		// remove an unknown replacement or clear an inherited setgid bit.
		fi, err := checkedStat(c, a.Path)
		if err != nil || !fi.IsDir() || fi.Mode()&(os.ModeSetuid|os.ModeSticky) != 0 {
			return ErrPartial
		}
		mode := 0700 | (fi.Mode() & os.ModeSetgid)
		if err := c.Chmod(a.Path, mode); err != nil {
			return ErrPartial
		}
		fi, err = checkedStat(c, a.Path)
		return verifyMode(fi, err, os.ModeDir|mode)
	case "create":
		return publish(c, a.Path, strings.NewReader(a.Content), int64(len(a.Content)), nil, "")
	case "rename":
		return mutationReply(c.Rename(a.Path, a.Target))
	case "delete":
		if info.Kind == "dir" {
			return mutationReply(c.RemoveDirectory(a.Path))
		}
		return mutationReply(c.Remove(a.Path))
	case "chmod":
		mode, _ := strconv.ParseUint(a.Mode, 8, 32)
		if info.Kind == "file" {
			// Bind chmod to the checked file handle, even if the name is
			// changed after FSTAT. Never fall back to following the path.
			f, err := c.Open(a.Path)
			if err != nil {
				return fileErr(err)
			}
			defer f.Close()
			opened, err := f.Stat()
			if err != nil || fileInfo(a.Path, opened).Version != info.Version {
				return ErrChanged
			}
			if err := f.Chmod(os.FileMode(mode)); err != nil {
				return mutationReply(err)
			}
			after, err := f.Stat()
			return verifyMode(after, err, os.FileMode(mode))
		}
		if err := c.Chmod(a.Path, os.FileMode(mode)); err != nil {
			return mutationReply(err)
		}
		after, err := checkedStat(c, a.Path)
		return verifyMode(after, err, os.ModeDir|os.FileMode(mode))
	case "edit":
		return publish(c, a.Path, strings.NewReader(a.Content), int64(len(a.Content)), &info, a.Digest)
	}
	return ErrInput
}

func publish(c *sftp.Client, p string, r io.Reader, size int64, previous *FileInfo, expect string) error {
	return publishVerified(c, p, size, previous, expect, func(f *sftp.File) error {
		n, err := io.Copy(f, io.LimitReader(r, size+1))
		if err != nil || n != size {
			return ErrFileOperation
		}
		return nil
	}, nil)
}

// The writer must finish before the temporary file can be verified. No
// data is written before mode 0600 is set. Only an explicit edit is allowed
// to replace an existing target. Failures remove the unpublished name while
// the transport is still available.
func publishVerified(c *sftp.Client, p string, size int64, previous *FileInfo, expect string, write func(*sftp.File) error, verify func(string) error) error {
	tmp := path.Join(path.Dir(p), ".portal-"+rand.Text()+".tmp")
	f, err := c.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL)
	if err != nil {
		return fileErr(err)
	}
	published := false
	var staged os.FileInfo
	defer func() {
		if published {
			return
		}
		// Best effort only. Never intentionally clean up a different
		// object if a concurrent process has replaced the temporary path.
		if staged == nil {
			staged, _ = f.Stat()
			f.Close()
		}
		if staged == nil || !staged.Mode().IsRegular() {
			return
		}
		if current, err := checkedStat(c, tmp); err == nil && fileInfo(tmp, current).Version == fileInfo(tmp, staged).Version {
			c.Remove(tmp)
		}
	}()
	if err := f.Chmod(0600); err != nil {
		return fileErr(err)
	}
	// Some servers acknowledge an attribute request without applying it.
	// Inspect the open handle before sending even the first content byte.
	initial, err := f.Stat()
	if verifyMode(initial, err, 0600) != nil || initial.Size() != 0 {
		return ErrAttributes
	}
	if err := write(f); err != nil {
		return err
	}
	if previous != nil {
		cur, err := ReadText(c, p)
		if err != nil {
			return err
		}
		if cur.Digest != expect || cur.Version != previous.Version {
			return ErrChanged
		}
		fi, err := f.Stat()
		if err != nil {
			return fileErr(err)
		}
		written := fileInfo(tmp, fi)
		if written.UID != previous.UID || written.GID != previous.GID {
			if err := f.Chown(int(previous.UID), int(previous.GID)); err != nil {
				return fileErr(err)
			}
		}
		mode, _ := strconv.ParseUint(previous.Mode, 8, 32)
		if err := f.Chmod(os.FileMode(mode)); err != nil {
			return fileErr(err)
		}
	}
	if _, ok := c.HasExtension("fsync@openssh.com"); ok {
		if err := f.Sync(); err != nil {
			return fileErr(err)
		}
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		return ErrChanged
	}
	actual := fileInfo(tmp, info)
	if previous == nil && actual.Mode != "600" || previous != nil &&
		(actual.Mode != previous.Mode || actual.UID != previous.UID || actual.GID != previous.GID) {
		return ErrAttributes
	}
	staged = info
	if err := f.Close(); err != nil {
		return fileErr(err)
	}
	if verify != nil {
		if err := verify(tmp); err != nil {
			return err
		}
	}
	leaf, err := checkedStat(c, tmp)
	if err != nil || fileInfo(tmp, leaf).Version != fileInfo(tmp, staged).Version {
		return ErrChanged
	}
	if previous != nil {
		current, statErr := checkedStat(c, p)
		if statErr != nil || fileInfo(p, current).Version != previous.Version {
			return ErrChanged
		}
		err = c.PosixRename(tmp, p)
	} else {
		if verify == nil {
			if err := absent(c, p); err != nil {
				return err
			}
		}
		err = c.Rename(tmp, p)
	}
	if err != nil {
		return mutationReply(err)
	}
	published = true
	return nil
}

// Change includes the destination or mode in the audit target. Only the
// private binding covers the version, original digest and new text digest.
func (a FileChange) Change() Change {
	resource := a.Path
	binding := a.Version
	switch a.Action {
	case "rename":
		resource = strconv.Quote(a.Path) + " → " + strconv.Quote(a.Target)
	case "chmod":
		resource += " · " + a.Mode
	case "create", "edit":
		binding += ":" + a.Digest + ":" + digest([]byte(a.Content))
	}
	return Change{Action: "file." + a.Action, Resource: resource, binding: binding}
}

func UploadChange(p string, size int64, expected string) Change {
	return Change{Action: "file.upload", Resource: p, binding: strconv.FormatInt(size, 10) + ":" + expected}
}

// RelayChanges ties each side of the transfer to both approved paths and
// the same source version. Valid paths never contain NUL.
func RelayChanges(from, to, version string) (source, destination Change) {
	source = Change{Action: "file.relay", Resource: from, binding: "from:" + version + "\x00" + to}
	destination = Change{Action: "file.relay", Resource: to, binding: "to:" + version + "\x00" + from}
	return
}
