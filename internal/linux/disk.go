package linux

import (
	"bytes"
	"cmp"
	"container/heap"
	"math"
	"path"
	"slices"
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
cd -P "$1" || exit 77
[ "$PWD" = "$1" ] || exit 78
if command -v ionice >/dev/null 2>&1; then ionice -c 3 -p "$$" >/dev/null 2>&1 || :; fi
`

const scanEnd = `
rc=$?
case $rc in
  0|1) printf '\000portal-status=%s\000' "$rc";;
  *) exit "$rc";;
esac`

const duScript = scanStart + `command -v du >/dev/null 2>&1 || exit 127
timeout -k 3 55 nice -n 15 du -x -B1 --max-depth=1 --null -- .` + scanEnd

const largeScript = scanStart + `command -v find >/dev/null 2>&1 || exit 127
timeout -k 3 55 nice -n 15 find . -xdev -type f -size "+${2}c" -printf '%s\t%p\0'` + scanEnd

type DiskItem struct {
	Path  string `json:"path"`
	Bytes uint64 `json:"bytes"`
}

// Keep the least significant entry at the root. A large find response can
// contain hundreds of thousands of small paths, but only 100 are displayed.
const diskItems = 100

type largest []DiskItem

func compareItem(a, b DiskItem) int {
	if a.Bytes != b.Bytes {
		return cmp.Compare(b.Bytes, a.Bytes)
	}
	return strings.Compare(a.Path, b.Path)
}

func (l largest) Len() int           { return len(l) }
func (l largest) Less(i, j int) bool { return compareItem(l[i], l[j]) > 0 }
func (l largest) Swap(i, j int)      { l[i], l[j] = l[j], l[i] }
func (l *largest) Push(x any)        { *l = append(*l, x.(DiskItem)) }
func (l *largest) Pop() any {
	last := len(*l) - 1
	item := (*l)[last]
	*l = (*l)[:last]
	return item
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
	out := DiskReport{Path: root}
	top := make(largest, 0, diskItems)
	base := strings.TrimSuffix(root, "/")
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
		n, raw, ok := bytes.Cut(field, []byte{'\t'})
		size, err := strconv.ParseUint(string(n), 10, 64)
		if !ok || err != nil {
			return DiskReport{}, ErrFormat
		}
		// The script enters the checked directory once. Do not normalize
		// dot segments or accept an absolute path supplied by a tool.
		if !large && string(raw) == "." {
			if rootSeen {
				return DiskReport{}, ErrFormat
			}
			rootSeen = true
			out.Total = size
			continue
		}
		relative, ok := bytes.CutPrefix(raw, []byte("./"))
		if !ok || len(relative) == 0 || len(base)+1+len(relative) > 4096 {
			out.Partial = true
			continue
		}
		p := string(raw[1:]) // /relative, before adding the common root
		if !ValidPath(p) || (!large && path.Dir(p) != "/") {
			out.Partial = true
			continue
		}
		if size > math.MaxUint64-sum {
			return DiskReport{}, ErrFormat
		}
		sum += size
		out.Count++
		item := DiskItem{Path: p, Bytes: size}
		if len(top) < diskItems {
			heap.Push(&top, item)
		} else if compareItem(item, top[0]) < 0 {
			top[0] = item
			heap.Fix(&top, 0)
		}
	}
	if large {
		out.Total = sum
	} else {
		if !rootSeen {
			return DiskReport{}, ErrUnsupported
		}
		out.Direct = delta(out.Total, sum)
	}
	slices.SortFunc(top, compareItem)
	out.Items, out.Other = top, sum
	for i := range top {
		out.Other -= top[i].Bytes
		top[i].Path = base + top[i].Path
	}
	return out, nil
}

func validTextPath(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		// U+FFFD could be the JSON decoder's replacement for invalid UTF-8
		// or an unpaired surrogate. Never map either onto a real filename.
		// Preserve the joiners used by scripts and emoji.
		if unicode.IsControl(r) || r == utf8.RuneError || r == '\u2028' || r == '\u2029' ||
			unicode.Is(unicode.Cf, r) && r != '\u200c' && r != '\u200d' {
			return false
		}
	}
	return true
}
