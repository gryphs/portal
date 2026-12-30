package linux

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/pkg/sftp"

	"portal/internal/sshtest"
)

// Seed isolated protocol fixtures without simulating an HTTP transfer.
func seedFile(c *sftp.Client, p string, r io.Reader, size int64) error {
	if !mutable(p) {
		return ErrProtected
	}
	if size < 0 || size > MaxTransfer {
		return ErrTooLarge
	}
	if err := absent(c, p); err != nil {
		return err
	}
	return publish(c, p, r, size, nil, "")
}

func testFiles(t *testing.T, fn func(*sftp.Client)) {
	t.Helper()
	testFS(t, sshtest.Files(), fn)
}

func testFS(t *testing.T, handlers sftp.Handlers, fn func(*sftp.Client)) {
	t.Helper()
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	server := sftp.NewRequestServer(left, handlers)
	defer server.Close()
	go server.Serve()
	c, err := sftp.NewClientPipe(right, right, sftp.MaxConcurrentRequestsPerFile(8), sftp.UseConcurrentWrites(true))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fn(c)
}

type aliasParent struct{ sftp.FileLister }

func (aliasParent) RealPath(p string) (string, error) {
	if p == "/alias" {
		return "/physical", nil
	}
	return p, nil
}

func TestRefuseRedirectedFileMutation(t *testing.T) {
	h := sshtest.Files()
	h.FileList = aliasParent{h.FileList}
	testFS(t, h, func(c *sftp.Client) {
		if err := c.Mkdir("/alias"); err != nil {
			t.Fatal(err)
		}
		if err := seedFile(c, "/source", strings.NewReader("ok"), 2); err != nil {
			t.Fatal(err)
		}
		source, err := ReadText(c, "/source")
		if err != nil {
			t.Fatal(err)
		}
		const p = "/alias/new"
		if _, err := ReadText(c, p); !errors.Is(err, ErrProtected) {
			t.Fatal("redirected content read", err)
		}
		for _, change := range []FileChange{
			{Action: "mkdir", Path: p},
			{Action: "create", Path: p},
			{Action: "rename", Path: "/source", Target: p, Version: source.Version},
			{Action: "delete", Path: p, Version: source.Version},
			{Action: "chmod", Path: p, Version: source.Version, Mode: "640"},
			{Action: "edit", Path: p, Version: source.Version, Digest: source.Digest},
		} {
			if err := ChangeFile(c, change); !errors.Is(err, ErrProtected) {
				t.Fatal(change.Action, err)
			}
		}
		if _, err := UploadVerified(t.Context(), c, p, strings.NewReader("ok"), 2, digest([]byte("ok"))); !errors.Is(err, ErrProtected) {
			t.Fatal("redirected upload", err)
		}
		if files, err := c.ReadDir("/alias"); err != nil || len(files) != 0 {
			t.Fatal("created a redirected temporary file", err)
		}
	})
}

func TestPipelinedReadText(t *testing.T) {
	testFiles(t, func(c *sftp.Client) {
		for i, size := range []int{0, 1, 32767, 32768, 32769, transferBlock, MaxEdit} {
			name := "/file" + string(rune('a'+i))
			data := strings.Repeat("x", size)
			if err := seedFile(c, name, strings.NewReader(data), int64(size)); err != nil {
				t.Fatal(err)
			}
			file, err := ReadText(c, name)
			if err != nil || file.Content != data || file.Digest != digest([]byte(data)) {
				t.Fatal(size, err)
			}
		}
	})
}

func TestFileLifecycle(t *testing.T) {
	// Use a real local filesystem over a process-private SFTP socket. The
	// upstream memory handler cannot apply directory permission attributes.
	rootPath := t.TempDir()
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	server, err := sftp.NewServer(left)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go server.Serve()
	c, err := sftp.NewClientPipe(right, right)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	{
		ctx := t.Context()
		dir := rootPath + "/project"
		if err := ChangeFile(c, FileChange{Action: "mkdir", Path: dir}); err != nil {
			t.Fatal("mkdir", err)
		}
		info, err := os.Stat(dir)
		if err != nil || info.Mode().Perm() != 0700 {
			t.Fatal("unexpected directory mode", err)
		}
		name := dir + "/一段文字 'a'.txt"
		const hello = "Hello Portal\n"
		if err := seedFile(c, name, strings.NewReader(hello), int64(len(hello))); err != nil {
			t.Fatal("upload", err)
		}
		if err := seedFile(c, name, strings.NewReader(""), 0); !errors.Is(err, ErrExists) {
			t.Fatal("overwrite", err)
		}
		for _, tc := range []struct {
			path  string
			mode  os.FileMode
			octal string
		}{
			{dir, 0750 | os.ModeSticky, "1750"},
			{dir, 0750 | os.ModeSetgid, "2750"},
			{name, 0750 | os.ModeSetuid, "4750"},
			{name, 0750 | os.ModeSetgid, "2750"},
		} {
			if err := os.Chmod(tc.path, tc.mode); err != nil {
				t.Fatal(err)
			}
			fi, err := c.Lstat(tc.path)
			if err != nil {
				t.Fatal(err)
			}
			item := fileInfo(tc.path, fi)
			if !item.SpecialMode || item.Mode != tc.octal {
				t.Fatalf("missing special mode %s: %v", tc.octal, item)
			}
			change := FileChange{Action: "chmod", Path: tc.path, Mode: "770", Version: item.Version}
			if err := ChangeFile(c, change); !errors.Is(err, ErrSpecialMode) || !errors.Is(err, ErrProtected) {
				t.Fatal("special chmod", err)
			}
			if tc.path == name {
				change.Action, change.Mode, change.Digest = "edit", "", digest([]byte(hello))
				if err := ChangeFile(c, change); !errors.Is(err, ErrSpecialMode) {
					t.Fatal("special edit", err)
				}
			}
			if after, err := os.Stat(tc.path); err != nil || after.Mode()&^os.ModeType != tc.mode {
				t.Fatal("mode changed", tc.octal, err)
			}
			if err := os.Chmod(tc.path, 0700); err != nil {
				t.Fatal(err)
			}
		}
		item, err := ReadText(c, name)
		if err != nil {
			t.Fatal(err)
		}
		if err := ChangeFile(c, FileChange{Action: "chmod", Path: name, Mode: "640", Version: item.Version}); err != nil {
			t.Fatal("handle chmod", err)
		}
		contents, err := ReadText(c, name)
		if err != nil || contents.Content != hello || contents.Mode != "640" {
			t.Fatal("read", err)
		}
		old := FileChange{Action: "edit", Path: name, Version: contents.Version, Digest: contents.Digest, Content: "Hello Portal 2\n"}
		if err := ChangeFile(c, old); err != nil {
			t.Fatal("edit", err)
		}
		if err := ChangeFile(c, old); !errors.Is(err, ErrChanged) {
			t.Fatal("conflict", err)
		}
		var b bytes.Buffer
		if err := Download(c, name, func(info FileInfo, r io.Reader) error { _, err := io.Copy(&b, r); return err }); err != nil || b.String() != old.Content {
			t.Fatal("download", err)
		}
		root, err := DirectoryList(ctx, c, rootPath)
		if err != nil || len(root.Items) != 1 || root.Items[0].Kind != "dir" {
			t.Fatal(root, err)
		}
		if err := ChangeFile(c, FileChange{Action: "delete", Path: dir, Version: root.Items[0].Version}); err == nil {
			t.Fatal("non-empty dir removed")
		}
		list, err := DirectoryList(ctx, c, dir)
		if err != nil || len(list.Items) != 1 {
			t.Fatal(err)
		}
		moved := dir + "/moved.txt"
		if err := ChangeFile(c, FileChange{Action: "rename", Path: name, Target: moved, Version: list.Items[0].Version}); err != nil {
			t.Fatal(err)
		}
		list, err = DirectoryList(ctx, c, dir)
		if err != nil || list.Items[0].Path != moved {
			t.Fatal(err, list)
		}
		if err := ChangeFile(c, FileChange{Action: "delete", Path: moved, Version: list.Items[0].Version}); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0700|os.ModeSetgid); err != nil {
			t.Fatal(err)
		}
		if err := ChangeFile(c, FileChange{Action: "mkdir", Path: dir + "/inherited"}); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(dir + "/inherited"); err != nil || fi.Mode()&permissionBits != 0700|os.ModeSetgid {
			t.Fatal("lost inherited setgid on private directory", err)
		}
	}
}

func TestFileFailureCleanup(t *testing.T) {
	testFiles(t, func(c *sftp.Client) {
		if err := seedFile(c, "/x", strings.NewReader("short"), 100); err == nil {
			t.Fatal("accepted short stream")
		}
		if err := seedFile(c, "/x", strings.NewReader("long"), 3); err == nil {
			t.Fatal("accepted oversized stream")
		}
		dir, err := DirectoryList(t.Context(), c, "/")
		if err != nil || len(dir.Items) != 0 {
			t.Fatal("temporary file left", err, dir)
		}
		if err := seedFile(c, "/binary", strings.NewReader("a\x00b"), 3); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadText(c, "/binary"); !errors.Is(err, ErrBinary) {
			t.Fatal(err)
		}
		if err := c.Symlink("/binary", "/alias"); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadText(c, "/alias"); !errors.Is(err, ErrProtected) {
			t.Fatal("followed link", err)
		}
	})
}

func TestFileValidation(t *testing.T) {
	for _, tc := range []FileChange{
		{Action: "mkdir", Path: ".."},
		{Action: "mkdir", Path: "/new", Target: "/other"},
		{Action: "delete", Path: "/file", Version: strings.Repeat("x", 64)},
		{Action: "delete", Path: "/file", Version: strings.Repeat("a", 64), Content: "unexpected"},
		{Action: "create", Path: "/new", Mode: "777"},
		{Action: "chmod", Path: "/file", Version: strings.Repeat("a", 64), Mode: "644", Target: "/other"},
		{Action: "mkdir", Path: "/x/../y"},
		{Action: "delete", Path: "/etc", Version: strings.Repeat("x", 64)},
		{Action: "chmod", Path: "/target", Mode: "7777", Version: strings.Repeat("x", 64)},
		{Action: "create", Path: "/proc/1/mem"},
		{Action: "create", Path: "/new", Content: strings.Repeat("x", MaxEdit+1)},
		{Action: "delete", Path: "/new"},
		{Action: "edit", Path: "/new", Version: strings.Repeat("x", 64)},
	} {
		if err := tc.Validate(); err == nil {
			t.Error("allowed", tc.Action)
		}
	}
}

type missingParent struct{ sftp.FileLister }

func (missingParent) RealPath(string) (string, error) { return "", os.ErrNotExist }

func TestMissingParentIsNotAnAbsentLeaf(t *testing.T) {
	h := sshtest.Files()
	h.FileList = missingParent{h.FileList}
	testFS(t, h, func(c *sftp.Client) {
		if err := c.Mkdir("/parent"); err != nil {
			t.Fatal(err)
		}
		a := FileChange{Action: "create", Path: "/parent/new", Content: "sample"}
		if _, err := InspectFileChange(c, a); !errors.Is(err, ErrChanged) {
			t.Fatal("preview accepted unknown parent", err)
		}
		if err := ChangeFile(c, a); !errors.Is(err, ErrChanged) {
			t.Fatal("write accepted unknown parent", err)
		}
		if files, err := c.ReadDir("/parent"); err != nil || len(files) != 0 {
			t.Fatal("created a file without a verified parent", err)
		}
	})
}

func TestPublishCleanupSkipsForeignReplacement(t *testing.T) {
	testFiles(t, func(c *sftp.Client) {
		var replaced string
		err := publishVerified(c, "/dest", 5, nil, "", func(f *sftp.File) error {
			_, err := f.Write([]byte("first"))
			return err
		}, func(tmp string) error {
			replaced = tmp
			if err := c.Rename(tmp, "/moved"); err != nil {
				t.Fatal(err)
			}
			if err := c.Mkdir(tmp); err != nil {
				t.Fatal(err)
			}
			return ErrVerification
		})
		if !errors.Is(err, ErrVerification) {
			t.Fatal(err)
		}
		if fi, err := c.Lstat(replaced); err != nil || !fi.IsDir() {
			t.Fatal("cleanup removed a different object", err)
		}
		if _, err := c.Lstat("/dest"); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("published despite failure", err)
		}
	})
}

func TestMutationReplyDistinguishesLostReceipt(t *testing.T) {
	for _, err := range []error{sftp.ErrSSHFxConnectionLost, io.EOF, io.ErrUnexpectedEOF, io.ErrClosedPipe, &os.PathError{Err: &sftp.StatusError{Code: uint32(sftp.ErrSSHFxNoConnection)}}} {
		if !errors.Is(mutationReply(err), ErrUncertain) {
			t.Fatal("lost reply", err)
		}
	}
	if mutationReply(nil) != nil || !errors.Is(mutationReply(os.ErrPermission), ErrPermission) {
		t.Fatal("unambiguous result misclassified")
	}
}

func TestPublishRefusesUnappliedPermissionsBeforeWriting(t *testing.T) {
	// Deliberately use the stock example handler. It acknowledges SETSTAT
	// but always reports 0644 for regular files, unlike sshtest.Files.
	testFS(t, sftp.InMemHandler(), func(c *sftp.Client) {
		called := false
		err := publishVerified(c, "/dest", 1, nil, "", func(*sftp.File) error {
			called = true
			return nil
		}, nil)
		if !errors.Is(err, ErrProtected) || called {
			t.Fatal("sent content without 0600", err)
		}
		if files, err := c.ReadDir("/"); err != nil || len(files) != 0 {
			t.Fatal("did not clean up rejected empty file", err)
		}
	})
}
