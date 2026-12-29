package linux

import (
	"bytes"
	"math"
	"strconv"
	"strings"
	"time"
)

// Delimit variable-length sections with NUL. No remote text is evaluated as
// shell source (including /etc/os-release).
const sampleScript = `# portal:metrics
sep() { printf '\000'; }
sample() {
  head -n 1 /proc/stat
  cat /proc/net/dev
}
sample
sep
cat /proc/uptime
sep
cat /proc/meminfo
sep
cat /proc/loadavg
sep
uname -n
uname -r
uname -m
sep
grep -m 1 '^PRETTY_NAME=' /etc/os-release 2>/dev/null || true
sep
grep -c '^cpu[0-9]' /proc/stat
grep -m 1 -E '^(model name|Hardware|Processor)[[:space:]]*:' /proc/cpuinfo 2>/dev/null || true
sep
df -Plk -x tmpfs -x devtmpfs -x squashfs 2>/dev/null || df -Pk 2>/dev/null
sep
cat /proc/sys/kernel/random/boot_id 2>/dev/null
sep
if [ "$1" = initial ]; then sleep 0.25; fi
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
	Device string `json:"device"`
	Path   string `json:"path"`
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
	lines := strings.Split(s, "\n")
	cpu := strings.Fields(lines[0])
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
	for _, line := range lines[1:] {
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
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 {
			m[strings.TrimSuffix(f[0], ":")] = number(f[1]) * 1024
		}
	}
	avail, ok := m["MemAvailable"]
	if !ok {
		avail = m["MemFree"] + m["Buffers"] + m["Cached"]
	}
	return memory(m["MemTotal"], avail), memory(m["SwapTotal"], m["SwapFree"])
}

func parseMounts(s string) ([]Mount, Usage) {
	list := make([]Mount, 0)
	var root Usage
	seen := map[string]bool{}
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || !strings.HasSuffix(f[4], "%") {
			continue
		}
		path := strings.Join(f[5:], " ")
		if !strings.HasPrefix(path, "/") || seen[path] || len(path) > 4096 {
			continue
		}
		switch f[0] {
		case "tmpfs", "devtmpfs", "shm", "overlay", "none":
			if path != "/" {
				continue
			}
		}
		total, used, avail := number(f[1])*1024, number(f[2])*1024, number(f[3])*1024
		if total == 0 || used > total || avail > total {
			continue
		}
		u := Usage{Total: total, Used: used, Available: avail, Percent: percent(used, used+avail)}
		if path == "/" {
			root = u
		}
		if len(list) < 128 || path == "/" {
			list = append(list, Mount{Device: f[0], Path: path, Usage: u})
		}
		seen[path] = true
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
	parts := bytes.Split(data, []byte{0})
	if len(parts) != 10 {
		return s, ErrFormat
	}
	field := func(i int) string { return strings.TrimSpace(string(parts[i])) }
	before, err := parseCounters(field(0))
	if err != nil {
		return s, err
	}
	after, err := parseCounters(field(9))
	if err != nil {
		return s, err
	}
	s.ticks = after
	s.bootID = field(8)
	s.At = now
	if prev != nil && prev.bootID == s.bootID && now.After(prev.At) && after.total > prev.ticks.total {
		before = prev.ticks
		elapsed = now.Sub(prev.At)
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
	kernel := strings.Split(field(4), "\n")
	cpu := strings.SplitN(field(6), "\n", 2)
	if len(load) < 4 || len(kernel) != 3 || s.RAM.Total == 0 {
		return Snapshot{}, ErrFormat
	}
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
	for i := range s.Load {
		s.Load[i] = finite(load[i])
	}
	_, procs, _ := strings.Cut(load[3], "/")
	s.Processes = int(number(procs))
	s.Mounts, s.Root = parseMounts(field(7))
	s.Disk = s.Root.Percent
	if s.Cores <= 0 || s.Cores > 1<<20 {
		return Snapshot{}, ErrFormat
	}
	return s, nil
}

func Collect(r Runner, prev *Snapshot) (Snapshot, error) {
	mode := "delta"
	if prev == nil {
		mode = "initial"
	}
	start := time.Now()
	data, err := r.Run(command(sampleScript, mode), nil, 512<<10)
	if err != nil {
		return Snapshot{}, err
	}
	return parseSnapshot(data, prev, time.Now().UTC(), time.Since(start))
}
