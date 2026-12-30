package linux

import (
	"bytes"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const factsTTL = 5 * time.Minute

var bootIDPattern = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)

// A warm sample reads the dynamic counters once. Compare the boot identity
// on the node so a reboot gets a complete two-point sample in the same exec.
// No remote text, including /etc/os-release, is evaluated as shell source.
const sampleScript = `# portal:metrics
sep() { printf '\000'; }
sample() {
  IFS= read -r cpu < /proc/stat || exit 77
  printf '%s\n' "$cpu"
  cat /proc/net/dev || exit 77
}
boot=
IFS= read -r boot < /proc/sys/kernel/random/boot_id 2>/dev/null || boot=
if [ -n "$boot" ] && [ "$boot" = "$2" ]; then
  printf delta
  fresh=no
else
  sample
  fresh=yes
fi
sep
IFS= read -r up < /proc/uptime || exit 77
printf '%s' "$up"
sep
grep -E '^(MemTotal|MemAvailable|MemFree|Buffers|Cached|SwapTotal|SwapFree):' /proc/meminfo || exit 77
sep
IFS= read -r load < /proc/loadavg || exit 77
printf '%s' "$load"
sep
if [ "$fresh" = no ] && [ "$1" = fast ]; then
  printf cached
  sep
  sep
else
  uname -n
  uname -r
  uname -m
  sep
  grep -m 1 '^PRETTY_NAME=' /etc/os-release 2>/dev/null || :
  sep
  grep -c '^cpu[0-9]' /proc/stat
  grep -m 1 -E '^(model name|Hardware|Processor)[[:space:]]*:' /proc/cpuinfo 2>/dev/null || :
fi
sep
df -Plk -x tmpfs -x devtmpfs -x squashfs 2>/dev/null || df -Plk 2>/dev/null
sep
printf '%s' "$boot"
sep
if [ "$fresh" = yes ]; then sleep 0.25; fi
sample
`

type Usage struct {
	Total     uint64  `json:"total"`
	Used      uint64  `json:"used"`
	Available uint64  `json:"available"`
	Percent   float64 `json:"percent"`
}

type Mount struct {
	Usage
	Device     string `json:"device"`
	Path       string `json:"path"`
	CanInspect bool   `json:"canInspect"`
}

type Point struct {
	At     time.Time `json:"at"`
	CPU    float64   `json:"cpu"`
	Memory float64   `json:"memory"`
	Disk   float64   `json:"disk"`
	Rx     float64   `json:"rx"`
	Tx     float64   `json:"tx"`
}

type Snapshot struct {
	Point
	Hostname  string     `json:"hostname"`
	OS        string     `json:"os"`
	Kernel    string     `json:"kernel"`
	Arch      string     `json:"arch"`
	Cores     int        `json:"cores"`
	Processor string     `json:"processor"`
	Uptime    uint64     `json:"uptime"`
	Load      [3]float64 `json:"load"`
	Processes int        `json:"processes"`
	RAM       Usage      `json:"ram"`
	Swap      Usage      `json:"swap"`
	Root      Usage      `json:"root"`
	Mounts    []Mount    `json:"mounts"`
	RxTotal   uint64     `json:"rxTotal"`
	TxTotal   uint64     `json:"txTotal"`
	factsAt   time.Time
	bootID    string
	ticks     counters
}

type counters struct {
	total uint64
	idle  uint64
	rx    uint64
	tx    uint64
}

func parseCounters(s string) (counters, error) {
	var c counters
	first, network, _ := strings.Cut(s, "\n")
	if len(first) > 4096 {
		return c, ErrFormat
	}
	cpu := strings.Fields(first)
	if len(cpu) < 5 || cpu[0] != "cpu" {
		return c, ErrFormat
	}
	// Guest ticks are included in user/nice by Linux.
	for _, n := range cpu[1:min(9, len(cpu))] {
		c.total += number(n)
	}
	c.idle = number(cpu[4])
	if len(cpu) > 5 {
		c.idle += number(cpu[5])
	}
	if c.total == 0 || c.idle > c.total {
		return c, ErrFormat
	}
	for line := range strings.SplitSeq(network, "\n") {
		if len(line) > 4096 {
			return c, ErrFormat
		}
		iface, fields, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(iface) == "lo" {
			continue
		}
		f := strings.Fields(fields)
		if len(f) < 9 {
			continue
		}
		c.rx += number(f[0])
		c.tx += number(f[8])
	}
	return c, nil
}

func percent(n, d uint64) float64 {
	if d == 0 {
		return 0
	}
	return math.Round(float64(min(n, d))*1000/float64(d)) / 10
}

func memory(total, available uint64) Usage {
	available = min(total, available)
	used := total - available
	return Usage{Total: total, Available: available, Used: used, Percent: percent(used, total)}
}

func parseMemory(s string) (Usage, Usage) {
	m := map[string]uint64{}
	for line := range strings.SplitSeq(s, "\n") {
		if len(line) > 4096 {
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 2 {
			key := strings.TrimSuffix(f[0], ":")
			switch key {
			case "MemTotal", "MemAvailable", "MemFree", "Buffers", "Cached", "SwapTotal", "SwapFree":
				m[key] = number(f[1]) * 1024
			}
		}
	}
	avail, ok := m["MemAvailable"]
	if !ok {
		avail = m["MemFree"] + m["Buffers"] + m["Cached"]
	}
	return memory(m["MemTotal"], avail), memory(m["SwapTotal"], m["SwapFree"])
}

// Match only the fixed columns. The final field is a path, including every
// space up to the newline. A device containing whitespace is ambiguous.
var dfRow = regexp.MustCompile(`^([^ \t]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+[0-9]+%[ \t]+(/.*)$`)

func parseMounts(s string) ([]Mount, Usage) {
	list := make([]Mount, 0)
	var root Usage
	seen := map[string]int{}
	for line := range strings.SplitSeq(s, "\n") {
		if len(line) > 8192 {
			continue
		}
		f := dfRow.FindStringSubmatch(line)
		if f == nil || !validTextPath(f[1]) || len(f[5]) > 4096 || !validTextPath(f[5]) {
			continue
		}
		path := f[5]
		if i, ok := seen[path]; ok {
			list[i].CanInspect = false
			continue
		}
		switch f[1] {
		case "tmpfs", "devtmpfs", "shm", "overlay", "none":
			if path != "/" {
				continue
			}
		}
		total, used, avail := number(f[2]), number(f[3]), number(f[4])
		if total == 0 || total > math.MaxUint64/1024 || used > total || avail > total {
			continue
		}
		u := Usage{Total: total * 1024, Used: used * 1024, Available: avail * 1024, Percent: percent(used, used+avail)}
		if path == "/" {
			root = u
		}
		if len(list) < 128 || path == "/" {
			// Some df implementations escape or replace non-printable bytes.
			// Never guess whether a displayed escape is part of the name.
			safe := scanAllowed(path) && !strings.ContainsAny(path, "\\?\uFFFD")
			seen[path] = len(list)
			list = append(list, Mount{Device: strings.Clone(f[1]), Path: strings.Clone(path), Usage: u, CanInspect: safe})
		}
	}
	return list, root
}

func finite(s string) float64 {
	n, err := strconv.ParseFloat(s, 64)
	if err != nil || n < 0 || math.IsNaN(n) || math.IsInf(n, 0) {
		return 0
	}
	return n
}

func delta(now, prev uint64) uint64 {
	if prev > now {
		return 0
	}
	return now - prev
}

func parseSnapshot(data []byte, prev *Snapshot, now time.Time, elapsed time.Duration) (Snapshot, error) {
	var s Snapshot
	parts := bytes.SplitN(data, []byte{0}, 11)
	if len(parts) != 10 {
		return s, ErrFormat
	}
	for _, i := range []int{1, 3, 4, 5, 6, 8} {
		if len(parts[i]) > 4096 {
			return s, ErrFormat
		}
	}
	field := func(i int) string { return strings.TrimSpace(string(parts[i])) }
	after, err := parseCounters(field(9))
	if err != nil {
		return s, err
	}
	s.ticks = after
	s.bootID = field(8)
	s.At = now
	var before counters
	if field(0) == "delta" {
		if prev == nil || !bootIDPattern.MatchString(s.bootID) || prev.bootID != s.bootID ||
			!now.After(prev.At) || after.total < prev.ticks.total {
			return Snapshot{}, ErrFormat
		}
		before = prev.ticks
		elapsed = now.Sub(prev.At)
	} else {
		before, err = parseCounters(field(0))
		if err != nil {
			return Snapshot{}, err
		}
	}
	total := delta(after.total, before.total)
	s.CPU = percent(delta(total, delta(after.idle, before.idle)), total)
	s.RxTotal, s.TxTotal = after.rx, after.tx
	if elapsed > 0 {
		s.Rx = float64(delta(after.rx, before.rx)) / elapsed.Seconds()
		s.Tx = float64(delta(after.tx, before.tx)) / elapsed.Seconds()
	}
	uptime, _, _ := strings.Cut(field(1), " ")
	s.Uptime = uint64(finite(uptime))
	s.RAM, s.Swap = parseMemory(field(2))
	s.Memory = s.RAM.Percent
	load := strings.Fields(field(3))
	if len(load) < 4 || s.RAM.Total == 0 {
		return Snapshot{}, ErrFormat
	}
	if field(4) == "cached" {
		if field(0) != "delta" || field(5) != "" || field(6) != "" || prev == nil ||
			prev.factsAt.IsZero() || now.Sub(prev.factsAt) > factsTTL+15*time.Second {
			return Snapshot{}, ErrFormat
		}
		s.factsAt = prev.factsAt
		s.Hostname, s.Kernel, s.Arch = prev.Hostname, prev.Kernel, prev.Arch
		s.OS, s.Cores, s.Processor = prev.OS, prev.Cores, prev.Processor
	} else {
		kernel := strings.SplitN(field(4), "\n", 4)
		cpu := strings.SplitN(field(6), "\n", 2)
		if len(kernel) != 3 {
			return Snapshot{}, ErrFormat
		}
		s.factsAt = now
		s.Hostname, s.Kernel, s.Arch = kernel[0], kernel[1], kernel[2]
		s.OS = strings.Trim(strings.TrimPrefix(field(5), "PRETTY_NAME="), "\"'")
		if s.OS == "" {
			s.OS = "Linux"
		}
		s.Cores = int(number(cpu[0]))
		if len(cpu) > 1 {
			_, v, _ := strings.Cut(cpu[1], ":")
			s.Processor = strings.TrimSpace(v)
		}
	}
	for i := range s.Load {
		s.Load[i] = finite(load[i])
	}
	_, procs, _ := strings.Cut(load[3], "/")
	s.Processes = int(number(procs))
	s.Mounts, s.Root = parseMounts(string(parts[7]))
	s.Disk = s.Root.Percent
	if s.Cores <= 0 || s.Cores > 1<<20 {
		return Snapshot{}, ErrFormat
	}
	return s, nil
}

func Collect(r Runner, prev *Snapshot) (Snapshot, error) {
	start := time.Now()
	mode, boot := "initial", ""
	if prev != nil && bootIDPattern.MatchString(prev.bootID) && start.After(prev.At) {
		mode, boot = "delta", prev.bootID
		if age := start.Sub(prev.factsAt); age >= 0 && age < factsTTL {
			mode = "fast"
		}
	}
	data, err := r.Run(command(metrics, mode, boot))
	if err != nil {
		return Snapshot{}, moduleError(err)
	}
	s, err := parseSnapshot(data, prev, time.Now().UTC(), time.Since(start))
	if err == nil && mode != "fast" && !s.factsAt.Equal(s.At) {
		return Snapshot{}, ErrFormat
	}
	return s, err
}
