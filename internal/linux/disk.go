package linux

import (
	"bytes"
	"math"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Scan roots stay on the selected filesystem. GNU timeout also bounds a
// detached remote scan if the SSH transport is interrupted.
const scanStart = `# portal:disk
command -v timeout >/dev/null 2>&1 && command -v nice >/dev/null 2>&1 || exit 127
[ -d "$1" ] && [ ! -L "$1" ] || exit 66
[ -r "$1" ] && [ -x "$1" ] || exit 77
physical=$(cd -P "$1" && pwd -P) || exit 77
[ "$physical" = "$1" ] || exit 78
if command -v ionice >/dev/null 2>&1; then ionice -c 3 -p "$$" >/dev/null 2>&1 || :; fi
`

const scanEnd = `
rc=$?
case $rc in
  0|1) printf '\000portal-status=%s\000' "$rc";;
  *) exit "$rc";;
esac`

const duScript = scanStart + `command -v du >/dev/null 2>&1 || exit 127
timeout -k 3 55 nice -n 15 du -x -B1 --max-depth=1 --null -- "$1"` + scanEnd

const largeScript = scanStart + `command -v find >/dev/null 2>&1 || exit 127
timeout -k 3 55 nice -n 15 find "$1" -xdev -type f -size "+${2}c" -printf '%s\t%p\0'` + scanEnd

type DiskItem struct {
	Path  string `json:"path"`
	Bytes uint64 `json:"bytes"`
}

type DiskReport struct {
	Path    string     `json:"path"`
	Items   []DiskItem `json:"items"`
	Count   int        `json:"count"`
	Total   uint64     `json:"total"`
	Direct  uint64     `json:"direct"`
	Other   uint64     `json:"other"`
	Partial bool       `json:"partial"`
}

func ValidPath(s string) bool {
	return s != "" && len(s) <= 4096 && strings.HasPrefix(s, "/") && path.Clean(s) == s && validTextPath(s)
}

func scanAllowed(s string) bool {
	if !ValidPath(s) {
		return false
	}
	for _, p := range []string{"/proc", "/sys", "/dev"} {
		if s == p || strings.HasPrefix(s, p+"/") {
			return false
		}
	}
	return true
}

// DiskUsage reports allocated bytes. Root-owned directory metadata and
// non-directory entries are included in Direct.
func DiskUsage(r Runner, root string) (DiskReport, error) {
	if !scanAllowed(root) {
		return DiskReport{}, ErrInput
	}
	data, err := r.Run(command(diskUsage, root))
	if err != nil {
		return DiskReport{}, moduleError(err)
	}
	return parseDisk(root, data, false)
}

// LargeFiles reports logical sizes, including sparse files.
func LargeFiles(r Runner, root string, minMiB int) (DiskReport, error) {
	if !scanAllowed(root) || minMiB < 1 || minMiB > 1<<20 {
		return DiskReport{}, ErrInput
	}
	data, err := r.Run(command(largeFiles, root, strconv.Itoa(minMiB)))
	if err != nil {
		return DiskReport{}, moduleError(err)
	}
	return parseDisk(root, data, true)
}

func parseDisk(root string, data []byte, large bool) (DiskReport, error) {
	out := DiskReport{Path: root, Items: []DiskItem{}}
	prefix := strings.TrimSuffix(root, "/") + "/"
	switch {
	case bytes.HasSuffix(data, []byte("\x00portal-status=0\x00")):
	case bytes.HasSuffix(data, []byte("\x00portal-status=1\x00")):
		out.Partial = true
	default:
		return DiskReport{}, ErrFormat
	}
	data = data[:len(data)-len("\x00portal-status=0\x00")]
	var sum uint64
	var rootSeen bool
	for len(data) != 0 {
		field, rest, ok := bytes.Cut(data, []byte{0})
		if !ok {
			return DiskReport{}, ErrFormat
		}
		data = rest
		n, p, ok := strings.Cut(string(field), "\t")
		size, err := strconv.ParseUint(n, 10, 64)
		if !ok || err != nil {
			return DiskReport{}, ErrFormat
		}
		if !large && p == root {
			rootSeen = true
			out.Total = size
			continue
		}
		if !strings.HasPrefix(p, prefix) || !ValidPath(p) || (!large && path.Dir(p) != root) {
			out.Partial = true
			continue
		}
		if size > math.MaxUint64-sum {
			return DiskReport{}, ErrFormat
		}
		sum += size
		out.Items = append(out.Items, DiskItem{Path: p, Bytes: size})
	}
	if large {
		out.Total = sum
	} else {
		if !rootSeen {
			return DiskReport{}, ErrUnsupported
		}
		out.Direct = delta(out.Total, sum)
	}
	sort.Slice(out.Items, func(i, j int) bool {
		if out.Items[i].Bytes == out.Items[j].Bytes {
			return out.Items[i].Path < out.Items[j].Path
		}
		return out.Items[i].Bytes > out.Items[j].Bytes
	})
	out.Count = len(out.Items)
	if out.Count > 100 {
		for _, i := range out.Items[100:] {
			out.Other += i.Bytes
		}
		out.Items = out.Items[:100]
	}
	return out, nil
}

func validTextPath(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return false
		}
	}
	return true
}
