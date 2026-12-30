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
)

func testFiles(t *testing.T, fn func(*sftp.Client)) {
	t.Helper()
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	server := sftp.NewRequestServer(left, sftp.InMemHandler())
	defer server.Close()
	go server.Serve()
	c, err := sftp.NewClientPipe(right, right, sftp.MaxConcurrentRequestsPerFile(8), sftp.UseConcurrentWrites(true))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fn(c)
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
		if err := Upload(c, name, strings.NewReader(hello), int64(len(hello))); err != nil {
			t.Fatal("upload", err)
		}
		if err := Upload(c, name, strings.NewReader(""), 0); !errors.Is(err, ErrExists) {
			t.Fatal("overwrite", err)
		}
		contents, err := ReadText(c, name)
		if err != nil || contents.Content != hello {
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
	}
}

func TestFileFailureCleanup(t *testing.T) {
	testFiles(t, func(c *sftp.Client) {
		if err := Upload(c, "/x", strings.NewReader("short"), 100); err == nil {
			t.Fatal("accepted short stream")
		}
		if err := Upload(c, "/x", strings.NewReader("long"), 3); err == nil {
			t.Fatal("accepted oversized stream")
		}
		dir, err := DirectoryList(t.Context(), c, "/")
		if err != nil || len(dir.Items) != 0 {
			t.Fatal("temporary file left", err, dir)
		}
		if err := Upload(c, "/binary", strings.NewReader("a\x00b"), 3); err != nil {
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
