package linux

import (
	"errors"
	"math"
	"strconv"
	"strings"
)

// Do not read cmdline, environ, fd links or memory. Only the identity
// fields and counters needed for a read-only snapshot leave the host.
// /proc/<pid>/stat's second field can include spaces, ')' and newlines.
// Strip through its last ") " before selecting the numbered fields.
const processDetail = `# portal:process-details
set -f
command -v awk >/dev/null 2>&1 && [ -d /proc/self ] || exit 127
dir="/proc/$1"
[ -d "$dir" ] || exit 66
stamp(){
  raw=$(cat "$dir/stat" 2>/dev/null) || exit 73
  set -- ${raw##*) }
  [ "$#" -ge 20 ] || exit 73
  printf '%s %s %s %s' "${20}" "${12}" "${13}" "${17}"
}
stamp
printf '\000'
awk -F: '$1 ~ /^(Name|State|Pid|PPid|Uid|Gid|VmRSS|VmHWM|VmSize|VmSwap|Threads|voluntary_ctxt_switches|nonvoluntary_ctxt_switches)$/ {print}' "$dir/status" || exit 77
printf '\000'
awk -F: '$1=="read_bytes" || $1=="write_bytes" {print}' "$dir/io" 2>/dev/null || :
printf '\000'
awk -F/ '$2=="system.slice" && $3 ~ /\.service$/ {print $3; exit}' "$dir/cgroup" 2>/dev/null || :
printf '\000'
awk '{print $1;exit}' /proc/uptime 2>/dev/null || :
printf '\000'
getconf CLK_TCK 2>/dev/null || :
printf '\000'
cat /proc/sys/kernel/random/boot_id 2>/dev/null || :
printf '\000'
stamp
`

var ErrProcessChanged = errors.New("process exited or PID changed identity")

type ProcessDetails struct {
	Version     string   `json:"version"`
	PID         uint64   `json:"pid"`
	Name        string   `json:"name"`
	Parent      uint64   `json:"parent"`
	State       string   `json:"state"`
	UID         uint64   `json:"uid"`
	GID         uint64   `json:"gid"`
	Threads     uint64   `json:"threads"`
	Nice        int      `json:"nice"`
	CPUSeconds  *float64 `json:"cpuSeconds,omitempty"`
	Age         *uint64  `json:"age,omitempty"`
	RSS         *uint64  `json:"rss,omitempty"`
	RSSPeak     *uint64  `json:"rssPeak,omitempty"`
	Virtual     *uint64  `json:"virtual,omitempty"`
	Swap        *uint64  `json:"swap,omitempty"`
	Read        *uint64  `json:"read,omitempty"`
	Written     *uint64  `json:"written,omitempty"`
	Voluntary   *uint64  `json:"voluntary,omitempty"`
	Preemptions *uint64  `json:"preemptions,omitempty"`
	Service     string   `json:"service"`
}

func processVersion(pid, start, boot string) string {
	return digest([]byte(strings.Join([]string{pid, start, boot}, "\x00")))
}

func InspectProcess(r Runner, pid, expected string) (ProcessDetails, error) {
	id, err := strconv.ParseUint(pid, 10, 31)
	if err != nil || id == 0 || strconv.FormatUint(id, 10) != pid || expected != "" && !IsSHA256(expected) {
		return ProcessDetails{}, ErrInput
	}
	data, err := r.Run(command(processInfo, pid))
	if err != nil {
		err = moduleError(err)
		if errors.Is(err, ErrMissing) || errors.Is(err, ErrChanged) {
			err = ErrProcessChanged
		}
		return ProcessDetails{}, err
	}
	parts := strings.SplitN(string(data), "\x00", 9)
	if len(parts) != 8 {
		return ProcessDetails{}, ErrFormat
	}
	begin, end := strings.Fields(parts[0]), strings.Fields(parts[7])
	if len(begin) != 4 || len(end) != 4 || counter(begin[0]) == nil {
		return ProcessDetails{}, ErrFormat
	}
	version := processVersion(pid, begin[0], strings.TrimSpace(parts[6]))
	if begin[0] != end[0] || expected != "" && expected != version {
		return ProcessDetails{}, ErrProcessChanged
	}

	fields := map[string]string{}
	for _, part := range parts[1:3] {
		for line := range strings.SplitSeq(part, "\n") {
			if line == "" {
				continue
			}
			key, value, ok := strings.Cut(line, ":")
			if !ok {
				return ProcessDetails{}, ErrFormat
			}
			if _, dup := fields[key]; dup {
				return ProcessDetails{}, ErrFormat
			}
			fields[key] = strings.TrimSpace(value)
		}
	}
	word := func(key string, index int) string {
		words := strings.Fields(fields[key])
		if len(words) <= index {
			return ""
		}
		return words[index]
	}
	// The second ID in each row is the effective user or group.
	uid, gid, parent := counter(word("Uid", 1)), counter(word("Gid", 1)), counter(fields["PPid"])
	nice, err := strconv.Atoi(end[3])
	if uid == nil || gid == nil || parent == nil || err != nil || fields["Pid"] != pid || fields["State"] == "" || number(fields["Threads"]) == 0 {
		return ProcessDetails{}, ErrFormat
	}
	kib := func(key string) *uint64 {
		v := counter(word(key, 0))
		if v == nil || word(key, 1) != "kB" || *v > math.MaxUint64/1024 {
			return nil
		}
		*v *= 1024
		return v
	}
	d := ProcessDetails{
		PID: id, Version: version, Name: fields["Name"], State: word("State", 0), Parent: *parent,
		UID: *uid, GID: *gid, Threads: number(fields["Threads"]), Nice: nice,
		RSS: kib("VmRSS"), RSSPeak: kib("VmHWM"), Virtual: kib("VmSize"), Swap: kib("VmSwap"),
		Read: counter(fields["read_bytes"]), Written: counter(fields["write_bytes"]),
		Voluntary: counter(fields["voluntary_ctxt_switches"]), Preemptions: counter(fields["nonvoluntary_ctxt_switches"]),
	}
	if name := strings.TrimSpace(parts[3]); serviceName(name) {
		d.Service = name
	}
	if hz := number(parts[5]); hz > 0 {
		if user, system := counter(end[1]), counter(end[2]); user != nil && system != nil {
			seconds := (float64(*user) + float64(*system)) / float64(hz)
			d.CPUSeconds = &seconds
		}
		if up := finite(strings.TrimSpace(parts[4])); up > 0 && up < math.MaxInt64 {
			age := uint64(max(0, up-float64(number(begin[0]))/float64(hz)))
			d.Age = &age
		}
	}
	return d, nil
}
