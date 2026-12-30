package linux

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/pkg/sftp"
)

func TestVerifiedTransfers(t *testing.T) {
	testFiles(t, func(c *sftp.Client) {
		ctx := t.Context()
		for i, data := range [][]byte{nil, []byte("node"), bytes.Repeat([]byte{0, 255, 1, 7, 92}, 145178)} {
			name := fmt.Sprintf("/test-%d", i)
			size := int64(len(data))
			want := digest(data)
			if _, err := UploadVerified(ctx, c, name, bytes.NewReader(data), size, ""); !errors.Is(err, ErrInput) {
				t.Fatal("missing confirmation digest", err)
			}
			if _, err := UploadVerified(ctx, c, name, bytes.NewReader(data), size, strings.Repeat("a", 64)); !errors.Is(err, ErrVerification) {
				t.Fatal("mismatch", err)
			}
			if err := absent(c, name); err != nil {
				t.Fatal("failed upload published")
			}
			if _, err := UploadVerified(ctx, c, name, bytes.NewReader(data), size+1, want); !errors.Is(err, ErrFileOperation) {
				t.Fatal("short", err)
			}
			sum, err := UploadVerified(ctx, c, name, bytes.NewReader(data), size, want)
			if err != nil || sum != want {
				t.Fatal("upload", err)
			}
			if _, err := UploadVerified(ctx, c, name, bytes.NewReader(data), size, want); !errors.Is(err, ErrExists) {
				t.Fatal("overwrite", err)
			}
			current, err := c.Lstat(name)
			if err != nil {
				t.Fatal(err)
			}
			version := fileInfo(name, current).Version
			check, err := FileChecksum(ctx, c, name, version)
			if err != nil || check.Version != version || check.Digest != want || check.Size != size {
				t.Fatal(check, err)
			}
			if _, err := FileChecksum(ctx, c, name, strings.Repeat("f", 64)); !errors.Is(err, ErrChanged) {
				t.Fatal(err)
			}
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			if _, err := FileChecksum(canceled, c, name, version); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		}
		files, err := c.ReadDir("/")
		if err != nil || len(files) != 3 {
			t.Fatal("temp files remain", len(files), err)
		}
		for _, value := range []string{"", "sha256", strings.Repeat("G", 64), strings.Repeat("a", 65), strings.Repeat("0", 63)} {
			if IsSHA256(value) {
				t.Fatal("accepted malformed digest")
			}
		}
	})
}
