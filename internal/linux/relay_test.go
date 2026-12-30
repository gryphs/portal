package linux

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/pkg/sftp"
)

func TestVerifiedRelay(t *testing.T) {
	testFiles(t, func(src *sftp.Client) {
		testFiles(t, func(dst *sftp.Client) {
			for _, size := range []int{0, 55, transferBlock*3 + 10517} {
				data := bytes.Repeat([]byte{0x85, 0, 0x82, 0x41}, size/4)
				from, to := "/data.bin", "/copy.bin"
				if err := seedFile(src, from, bytes.NewReader(data), int64(len(data))); err != nil {
					t.Fatal(err)
				}
				stat, err := src.Lstat(from)
				if err != nil {
					t.Fatal(err)
				}
				version := fileInfo(from, stat).Version
				phases := map[string]int64{}
				report := func(phase string, done, total int64) error {
					if done < phases[phase] || done > total || total != int64(len(data)) {
						t.Errorf("phase=%s done=%d", phase, done)
					}
					phases[phase] = done
					return nil
				}
				if _, err := Relay(t.Context(), src, dst, from, to, strings.Repeat("x", 64), report); !errors.Is(err, ErrInput) {
					t.Fatal(err)
				}
				if _, err := Relay(t.Context(), src, dst, from, to, strings.Repeat("0", 64), report); !errors.Is(err, ErrChanged) {
					t.Fatal(err)
				}
				if _, err := Relay(t.Context(), src, dst, from, "/etc", version, report); !errors.Is(err, ErrProtected) {
					t.Fatal(err)
				}
				if _, err := Relay(t.Context(), src, dst, from, to, version, func(string, int64, int64) error { return context.Canceled }); !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
				if _, err := dst.Lstat(to); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("canceled relay published", err)
				}
				items, err := dst.ReadDir("/")
				if err != nil || len(items) != 0 {
					t.Fatal("temporary file left after canceled transfer", items, err)
				}
				sum, err := Relay(t.Context(), src, dst, from, to, version, report)
				if err != nil || sum != digest(data) || len(phases) != 2 || phases["verify"] != int64(len(data)) {
					t.Fatal(sum, phases, err)
				}
				if _, err := Relay(t.Context(), src, dst, from, to, version, report); !errors.Is(err, ErrExists) {
					t.Fatal("overwritten", err)
				}
				if err := src.Remove(from); err != nil {
					t.Fatal(err)
				}
				if err := dst.Remove(to); err != nil {
					t.Fatal(err)
				}
			}
		})
	})
}

func TestRelayRefusesChangedSource(t *testing.T) {
	testFiles(t, func(src *sftp.Client) {
		testFiles(t, func(dst *sftp.Client) {
			if err := seedFile(src, "/source", strings.NewReader("abc"), 3); err != nil {
				t.Fatal(err)
			}
			fi, _ := src.Lstat("/source")
			_, err := Relay(t.Context(), src, dst, "/source", "/dest", fileInfo("/source", fi).Version, func(phase string, done, total int64) error {
				if phase == "verify" && done == total {
					return src.Remove("/source")
				}
				return nil
			})
			if !errors.Is(err, ErrChanged) {
				t.Fatal(err)
			}
			if _, err := dst.Lstat("/dest"); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("published changed file", err)
			}
		})
	})
}
