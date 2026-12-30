package linux

import (
	"regexp"
	"slices"
	"sort"
	"strings"
)

type Unit struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Active      string `json:"active"`
	Sub         string `json:"sub"`
	Enabled     string `json:"enabled"`
	Protected   bool   `json:"protected"`
	Manageable  bool   `json:"manageable"`
}

var validUnit = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.@:-]{0,245}\.service$`)

// Starting a systemd helper can itself power off, suspend, or reset the
// machine. Firewall backends can also replace the whole active ruleset.
// Keep these read-only even for start/enable and via alternate unit names.
func lockedUnit(name string) bool {
	return strings.HasPrefix(name, "systemd-") || dangerousActivation(name)
}

// Check what starting a service would pull in. Many ordinary services
// depend on harmless systemd helpers. Only block named destructive actions
// and firewall backends here, including the corresponding power targets.
func dangerousActivation(name string) bool {
	if name == "sleep.target" {
		return true
	}
	if !strings.HasSuffix(name, ".service") && !strings.HasSuffix(name, ".target") {
		return false
	}
	base, _, _ := strings.Cut(name[:strings.LastIndexByte(name, '.')], "@")
	base = strings.TrimPrefix(base, "systemd-")
	switch base {
	case "reboot", "poweroff", "halt", "shutdown", "kexec", "soft-reboot", "suspend", "hibernate",
		"hybrid-sleep", "suspend-then-hibernate", "emergency", "rescue", "factory-reset",
		"firewalld", "ufw", "nftables", "iptables", "ip6tables", "netfilter-persistent":
		return true
	}
	return false
}

func ProtectedUnit(name string) bool {
	return lockedUnit(name) || strings.HasPrefix(name, "sshd@") || strings.HasPrefix(name, "ssh@") ||
		slices.Contains([]string{"ssh.service", "sshd.service", "portal.service", "dbus.service", "network.service", "networking.service", "NetworkManager.service", "dropbear.service"}, name)
}

const systemdCheck = `command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] || exit 127
`

const serviceList = `# portal:services
systemctl --no-ask-password --no-legend --no-pager --plain --full --type=service --all list-units || exit 77
printf '\000'
systemctl --no-ask-password --no-legend --no-pager --full --type=service list-unit-files || exit 77
`

const maxServices = 16 << 10

func Services(r Runner) ([]Unit, error) {
	data, err := r.Run(command(services))
	if err != nil {
		return nil, moduleError(err)
	}
	active, files, ok := strings.Cut(string(data), "\x00")
	if !ok || strings.ContainsRune(files, 0) {
		return nil, ErrFormat
	}
	units := map[string]Unit{}
	for line := range strings.SplitSeq(active, "\n") {
		if len(line) > 16<<10 {
			return nil, ErrTooLarge
		}
		f := strings.Fields(line)
		if len(f) < 4 || !strings.HasSuffix(f[0], ".service") {
			continue
		}
		units[f[0]] = Unit{Name: f[0], Active: f[2], Sub: f[3], Description: strings.Join(f[4:], " ")}
		if len(units) > maxServices {
			return nil, ErrTooLarge
		}
	}
	for line := range strings.SplitSeq(files, "\n") {
		if len(line) > 16<<10 {
			return nil, ErrTooLarge
		}
		f := strings.Fields(line)
		if len(f) < 2 || !strings.HasSuffix(f[0], ".service") {
			continue
		}
		u, ok := units[f[0]]
		if !ok {
			u = Unit{Name: f[0], Active: "inactive", Sub: "dead"}
		}
		u.Enabled = f[1]
		units[f[0]] = u
		if len(units) > maxServices {
			return nil, ErrTooLarge
		}
	}
	if len(units) == 0 && (strings.TrimSpace(active) != "" || strings.TrimSpace(files) != "") {
		return nil, ErrFormat
	}
	out := make([]Unit, 0, len(units))
	for _, u := range units {
		u.Protected = ProtectedUnit(u.Name)
		u.Manageable = serviceName(u.Name) && u.Enabled != "alias" && !lockedUnit(u.Name)
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

type UnitAction struct {
	Name   string `json:"name"`
	Action string `json:"action"`
}

func (a UnitAction) Validate() error {
	if !serviceName(a.Name) {
		return ErrInput
	}
	switch a.Action {
	case "start", "enable":
		if lockedUnit(a.Name) {
			return ErrProtected
		}
	case "stop", "restart", "reload", "disable":
		if ProtectedUnit(a.Name) {
			return ErrProtected
		}
	default:
		return ErrInput
	}
	return nil
}

func (a UnitAction) Change() Change {
	return Change{Action: "service." + a.Action, Resource: a.Name}
}

const serviceWrite = `# portal:service-change
systemctl --no-ask-password --no-pager "$1" -- "$2"`

func (a UnitAction) plan(r Runner) (Command, UnitDetails, error) {
	if err := a.Validate(); err != nil {
		return Command{}, UnitDetails{}, err
	}
	// Do not redirect an approved operation via a systemd alias. Inspect
	// the live primary ID and every known name, not just the list view.
	unit, err := InspectService(r, a.Name)
	if err != nil {
		return Command{}, UnitDetails{}, err
	}
	if err := a.check(unit); err != nil {
		return Command{}, UnitDetails{}, err
	}
	return command(serviceChange, a.Action, a.Name), unit, nil
}

func ChangeService(r Runner, a UnitAction) error {
	cmd, _, err := a.plan(r)
	if err != nil {
		return err
	}
	_, err = r.Run(cmd)
	return moduleError(err)
}

func (a UnitAction) check(unit UnitDetails) error {
	if unit.protectedStart && (a.Action == "start" || a.Action == "restart") ||
		unit.protectedStop && (a.Action == "stop" || a.Action == "restart") ||
		unit.protectedReload && a.Action == "reload" {
		return ErrProtected
	}
	if unit.Locked || unit.Protected && a.Action != "start" && a.Action != "enable" {
		return ErrProtected
	}
	if unit.Name != a.Name || unit.Load != "loaded" {
		return ErrChanged
	}
	if a.Action == "reload" && !unit.CanReload {
		return ErrUnsupported
	}
	return nil
}

type Process struct {
	PID    uint64  `json:"pid"`
	User   string  `json:"user"`
	CPU    float64 `json:"cpu"`
	Memory float64 `json:"memory"`
	RSS    uint64  `json:"rss"`
	Age    uint64  `json:"age"`
	State  string  `json:"state"`
	Name   string  `json:"name"`
}

// Only comm is collected. Command-line arguments may contain secrets.
const processList = `# portal:processes
command -v ps >/dev/null 2>&1 || exit 127
ps -eo pid=,user:32=,pcpu=,pmem=,rss=,etimes=,stat=,comm= --sort=-pcpu | head -n 2000 || exit 127`

func Processes(r Runner) ([]Process, error) {
	data, err := r.Run(command(processes))
	if err != nil {
		return nil, moduleError(err)
	}
	result := make([]Process, 0)
	for line := range strings.SplitSeq(string(data), "\n") {
		if len(line) > 4096 {
			return nil, ErrTooLarge
		}
		f := strings.Fields(line)
		if len(f) < 8 || number(f[0]) == 0 {
			continue
		}
		result = append(result, Process{PID: number(f[0]), User: f[1], CPU: finite(f[2]), Memory: finite(f[3]), RSS: number(f[4]) * 1024,
			Age: number(f[5]), State: f[6], Name: strings.Join(f[7:], " ")})
		if len(result) == 2000 {
			break
		}
	}
	// ps itself must have been visible. Don't cache empty or malformed
	// output from a failed pipeline.
	if len(result) == 0 {
		return nil, ErrFormat
	}
	return result, nil
}
