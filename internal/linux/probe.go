package linux

import (
	"bytes"
	_ "embed"
	"math"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

//go:embed probe.sh
var probeScript string

const LoginWindow = 15 * time.Minute

// A completed, empty read and a blind spot must never be interchangeable.
type Coverage string

const (
	Complete   Coverage = "complete"
	Partial    Coverage = "partial"
	Missing    Coverage = "missing"
	Denied     Coverage = "denied"
	Invalid    Coverage = "invalid"
	Unverified Coverage = "unverified"
)

type Evidence[T any] struct {
	Status Coverage
	Items  []T
}

func (e Evidence[T]) Available() bool { return e.Status == Complete || e.Status == Partial }

type Login struct {
	At      time.Time `json:"at"`
	Success bool      `json:"success"`
	Method  string    `json:"method"`
	User    string    `json:"user,omitempty"`
	IP      string    `json:"ip"`
}

type ServiceEvidence struct {
	Name, State, Location string
	PID                   uint32
}

type ThreadCounters struct {
	PID, TID     uint32
	Start, Ticks uint64
}

type StartupEvidence struct {
	Path string
	Line int
	Kind string
}

type LocalUser struct {
	Name              string
	UID               uint32
	EmptyField, Shell bool
}

type GroupMember struct {
	Group, User string
}

type Permission struct {
	Path string
	UID  uint32
	Mode uint32
}

// ProbeSample is internal, short-lived input to the evaluator. Neither raw
// sections nor a full account/process list should be published or persisted.
type ProbeSample struct {
	Logins       Evidence[Login]
	LogSource    string
	LogUntil     time.Time
	Policy       Evidence[string]
	Units        Evidence[ServiceEvidence]
	Enabled      Evidence[string]
	Threads      Evidence[ThreadCounters]
	Boot         string
	Uptime       float64
	TickRate     uint64
	Startup      Evidence[StartupEvidence]
	StartupFiles int
	Accounts     Evidence[LocalUser]
	Groups       Evidence[GroupMember]
	Permissions  Evidence[Permission]
	Listeners    Evidence[Listener]
}

func ProbeSecurity(r Runner) (ProbeSample, error) {
	out, err := r.Run(command(securityProbe))
	if err != nil {
		return ProbeSample{}, moduleError(err)
	}
	return parseProbe(out)
}

type probeSection struct {
	status Coverage
	data   []byte
}

func parseProbe(out []byte) (ProbeSample, error) {
	var s ProbeSample
	if len(out) > 2<<20 {
		return s, ErrTooLarge
	}
	names := [...]string{"logins", "policy", "units", "enabled", "threads", "startup", "accounts", "group_members", "permissions", "listeners"}
	fields := bytes.SplitN(out, []byte{0}, 3*len(names)+1)
	if len(fields) != 3*len(names)+1 || string(fields[len(fields)-1]) != "end" {
		return s, ErrFormat
	}
	parts := make(map[string]probeSection, len(names))
	for i, name := range names {
		if string(fields[i*3]) != name {
			return s, ErrFormat
		}
		section := probeSection{status: Invalid}
		switch string(fields[i*3+2]) {
		case "0":
			section.status = Complete
		case "10":
			section.status = Partial
		case "3":
			section.status = Unverified
		case "77":
			section.status = Denied
		case "127":
			section.status = Missing
		}
		if section.status == Complete || section.status == Partial {
			section.data = fields[i*3+1]
		}
		parts[name] = section
	}
	s.parseLogins(parts["logins"])
	s.Policy = readEvidence(parts["policy"], 3, true, parsePolicy)
	if len(s.Policy.Items) != 3 && s.Policy.Available() {
		s.Policy.Status = Partial
	}
	s.Units = readEvidence(parts["units"], 2048, true, parseServiceEvidence)
	s.Enabled = readEvidence(parts["enabled"], 2048, false, parseEnabled)
	s.parseThreads(parts["threads"])
	s.parseStartup(parts["startup"])
	s.Accounts = readEvidence(parts["accounts"], 2048, true, parseAccount)
	if s.Accounts.Status == Complete && !slices.ContainsFunc(s.Accounts.Items, func(a LocalUser) bool { return a.Name == "root" }) {
		s.Accounts.Status = Partial
	}
	s.Groups = readEvidence(parts["group_members"], 2048, false, parseGroupMember)
	s.Permissions = readEvidence(parts["permissions"], 10, true, parsePermission)
	for _, name := range []string{"/etc/passwd", "/etc/group", "/etc/shadow"} {
		if s.Permissions.Status == Complete && !slices.ContainsFunc(s.Permissions.Items, func(p Permission) bool { return p.Path == name }) {
			s.Permissions.Status = Partial
		}
	}
	s.Listeners = readEvidence(parts["listeners"], 2048, false, parseListener)
	return s, nil
}

// Parse rows independently so a bad record cannot erase a valid warning.
// The optional key is unique within a section. No parser retains the raw
// command buffer or text that did not match its allowed format.
func readEvidence[T any](p probeSection, limit int, required bool, parse func([]string) (T, string, bool)) Evidence[T] {
	e := Evidence[T]{Status: p.status}
	if !e.Available() {
		return e
	}
	seen := map[string]bool{}
	remaining := 2*limit + 16
	for line := range bytes.SplitSeq(p.data, []byte{'\n'}) {
		// Cap work even for a malformed peer sending a flood of empty,
		// duplicate or rejected rows inside an otherwise bounded frame.
		if remaining == 0 {
			e.Status = Partial
			break
		}
		remaining--
		if len(line) == 0 {
			continue
		}
		if len(e.Items) >= limit {
			e.Status = Partial
			break
		}
		if len(line) > 512 {
			e.Status = Partial
			continue
		}
		v, key, ok := parse(strings.Fields(string(line)))
		if !ok || key != "" && seen[key] {
			e.Status = Partial
			continue
		}
		if key != "" {
			seen[key] = true
		}
		e.Items = append(e.Items, v)
	}
	if len(e.Items) == 0 && (required || len(bytes.TrimSpace(p.data)) > 0) {
		e.Status = Invalid
	}
	return e
}

func parsePolicy(f []string) (string, string, bool) {
	if len(f) != 2 {
		return "", "", false
	}
	allowed := f[1] == "yes" || f[1] == "no"
	switch f[0] {
	case "permitrootlogin":
		allowed = allowed || slices.Contains([]string{"prohibit-password", "without-password", "forced-commands-only"}, f[1])
	case "permitemptypasswords", "passwordauthentication":
	default:
		allowed = false
	}
	return strings.Join(f, " "), f[0], allowed
}

var (
	localUserName = regexp.MustCompile(`^[a-zA-Z0-9_.@-]{1,63}\$?$`)
	enabledName   = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.@:-]{0,245}\.(service|timer)$`)
	startupPath   = regexp.MustCompile(`^(crontab|rc\.local|cron\.d/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,254})$`)
)

func parseServiceEvidence(f []string) (ServiceEvidence, string, bool) {
	if len(f) != 4 || !serviceName(f[0]) || !decimal(f[2], 0, math.MaxInt32) ||
		!slices.Contains([]string{"active", "inactive", "activating", "deactivating", "failed", "reloading", "maintenance", "refreshing"}, f[1]) ||
		!slices.Contains([]string{"temporary", "miner", "fragment", "normal"}, f[3]) {
		return ServiceEvidence{}, "", false
	}
	return ServiceEvidence{Name: f[0], State: f[1], PID: uint32(number(f[2])), Location: f[3]}, f[0], true
}

func parseEnabled(f []string) (string, string, bool) {
	if len(f) != 1 || !enabledName.MatchString(f[0]) {
		return "", "", false
	}
	return f[0], f[0], true
}

func (s *ProbeSample) parseThreads(p probeSection) {
	head, rest, _ := bytes.Cut(p.data, []byte{'\n'})
	s.Threads.Status = p.status
	if !s.Threads.Available() {
		return
	}
	if len(head) > 96 {
		s.Threads.Status = Invalid
		return
	}
	f := strings.Fields(string(head))
	if len(f) != 3 || !bootIDPattern.MatchString(f[0]) || !decimal(f[2], 1, 1000000) || finite(f[1]) <= 0 || finite(f[1]) > 1<<34 {
		s.Threads.Status = Invalid
		return
	}
	s.Boot, s.Uptime, s.TickRate = f[0], finite(f[1]), number(f[2])
	maxTicks := uint64((s.Uptime + 20) * float64(s.TickRate))
	p.data = rest
	s.Threads = readEvidence(p, 4096, true, func(f []string) (ThreadCounters, string, bool) {
		if len(f) != 5 || !decimal(f[0], 1, math.MaxInt32) || !decimal(f[1], 1, math.MaxInt32) {
			return ThreadCounters{}, "", false
		}
		for _, v := range f[2:] {
			if !decimal(v, 0, int64(maxTicks)) {
				return ThreadCounters{}, "", false
			}
		}
		t := ThreadCounters{uint32(number(f[0])), uint32(number(f[1])), number(f[2]), number(f[3]) + number(f[4])}
		return t, f[1], t.Start+t.Ticks <= maxTicks
	})
}

func (s *ProbeSample) parseStartup(p probeSection) {
	data := bytes.TrimSuffix(p.data, []byte{'\n'})
	last := bytes.LastIndexByte(data, '\n')
	s.Startup.Status = p.status
	if !s.Startup.Available() {
		return
	}
	if len(data)-last > 16 {
		s.Startup.Status = Invalid
		return
	}
	tail := strings.Fields(string(data[last+1:]))
	if len(tail) != 2 || tail[0] != "files" || !decimal(tail[1], 1, 64) {
		s.Startup.Status = Invalid
		return
	}
	s.StartupFiles = int(number(tail[1]))
	p.data = data[:last+1]
	s.Startup = readEvidence(p, 128, false, func(f []string) (StartupEvidence, string, bool) {
		if len(f) != 3 || !startupPath.MatchString(f[0]) || !decimal(f[1], 1, 262144) || f[2] != "temporary" && f[2] != "pipe" {
			return StartupEvidence{}, "", false
		}
		return StartupEvidence{"/etc/" + f[0], int(number(f[1])), f[2]}, f[0] + ":" + f[1], true
	})
}

func parseAccount(f []string) (LocalUser, string, bool) {
	if len(f) != 4 || !localUserName.MatchString(f[0]) || !decimal(f[1], 0, math.MaxUint32-1) || !decimal(f[2], 0, 1) || !decimal(f[3], 0, 1) {
		return LocalUser{}, "", false
	}
	return LocalUser{f[0], uint32(number(f[1])), f[2] == "1", f[3] == "1"}, f[0], true
}

func parseGroupMember(f []string) (GroupMember, string, bool) {
	if len(f) != 2 || !slices.Contains([]string{"root", "sudo", "wheel", "docker", "lxd"}, f[0]) || !localUserName.MatchString(f[1]) {
		return GroupMember{}, "", false
	}
	return GroupMember{Group: f[0], User: f[1]}, f[0] + " " + f[1], true
}

func parsePermission(f []string) (Permission, string, bool) {
	if len(f) != 3 || !slices.Contains([]string{"passwd", "group", "shadow", "sudoers", "sudoers.d", "ssh/sshd_config", "systemd/system", "cron.d", "crontab", "rc.local"}, f[0]) || !decimal(f[1], 0, math.MaxUint32-1) {
		return Permission{}, "", false
	}
	mode, err := strconv.ParseUint(f[2], 8, 12)
	return Permission{"/etc/" + f[0], uint32(number(f[1])), uint32(mode)}, f[0], err == nil
}

func parseListener(f []string) (Listener, string, bool) {
	if len(f) != 2 || f[0] != "tcp" && f[0] != "udp" || len(f[1]) > 128 {
		return Listener{}, "", false
	}
	host, port, err := net.SplitHostPort(f[1])
	if err != nil || !decimal(port, 1, 65535) {
		return Listener{}, "", false
	}
	if host != "*" {
		host, _, _ = strings.Cut(host, "%")
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return Listener{}, "", false
		}
		host = addr.Unmap().String()
	}
	// Multiple sockets may share an endpoint (SO_REUSEPORT).
	return Listener{Protocol: f[0], Address: net.JoinHostPort(host, port)}, "", true
}
