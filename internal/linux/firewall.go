package linux

import (
	"errors"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type FirewallRule struct {
	Port      int    `json:"port"`
	Protocol  string `json:"protocol"`
	Policy    string `json:"policy"`
	Source    string `json:"source"`
	Permanent bool   `json:"permanent"`
	Runtime   bool   `json:"runtime"`
}

type FirewallState struct {
	Backend string         `json:"backend"`
	Active  bool           `json:"active"`
	Zone    string         `json:"zone"`
	SSHPort int            `json:"sshPort"`
	Rules   []FirewallRule `json:"rules"`
	Raw     string         `json:"raw"`
	Version string         `json:"version"`
}

type FirewallChange struct {
	FirewallRule
	Action  string `json:"action"`
	Backend string `json:"backend"`
	Version string `json:"version"`
}

const firewallRead = `# portal:firewall
printf '%s\000' "${SSH_CONNECTION##* }"
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  zone=$(firewall-cmd --get-default-zone) || exit 77
  printf 'firewalld\000%s\000' "$zone"
  firewall-cmd --zone="$zone" --list-ports || exit 77
  printf '\000'
  firewall-cmd --permanent --zone="$zone" --list-ports || exit 77
  printf '\000'
  firewall-cmd --zone="$zone" --list-all || exit 77
elif command -v ufw >/dev/null 2>&1; then
  printf 'ufw\000'
  ufw status verbose || exit 77
elif command -v nft >/dev/null 2>&1; then
  printf 'nftables\000'
  nft list ruleset || exit 77
elif command -v iptables-save >/dev/null 2>&1; then
  printf 'iptables\000'
  iptables-save || exit 77
else
  printf 'none\000'
fi
`

var zoneName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,62}$`)

func parsePort(port string) (int, string, bool) {
	n, proto, ok := strings.Cut(port, "/")
	if !ok || proto != "tcp" && proto != "udp" {
		return 0, "", false
	}
	p, err := strconv.Atoi(n)
	if err != nil || p < 1 || p > 65535 {
		return 0, "", false
	}
	return p, proto, true
}

func normalizeSource(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "any" || s == "Anywhere" {
		return "any", nil
	}
	if prefix, err := netip.ParsePrefix(s); err == nil {
		if prefix.Addr().Is4In6() || prefix.Addr().IsMulticast() || prefix.Masked() != prefix || prefix.Bits() == 0 {
			return "", ErrInput
		}
		if prefix.IsSingleIP() {
			return prefix.Addr().String(), nil
		}
		return prefix.String(), nil
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() {
		return "", ErrInput
	}
	return ip.Unmap().String(), nil
}

// Only single-port incoming rules that can be reconstructed without an
// interface, range or profile are editable. Everything else stays visible in
// Raw, avoiding deletion by unstable numbered indexes.
func parseUFW(raw string) []FirewallRule {
	rules := []FirewallRule{}
	seen := map[FirewallRule]bool{}
	for line := range strings.SplitSeq(raw, "\n") {
		if len(line) > 4096 {
			continue
		}
		base, _, _ := strings.Cut(line, "#")
		f := strings.Fields(strings.ReplaceAll(base, "(v6)", ""))
		if len(f) != 4 || f[2] != "IN" || (f[1] != "ALLOW" && f[1] != "DENY") {
			continue
		}
		p, proto, ok := parsePort(f[0])
		if !ok {
			continue
		}
		source, err := normalizeSource(f[3])
		if err != nil {
			continue
		}
		r := FirewallRule{Port: p, Protocol: proto, Policy: strings.ToLower(f[1]), Source: source, Runtime: true, Permanent: true}
		if !seen[r] {
			seen[r] = true
			rules = append(rules, r)
		}
	}
	return rules
}

func Firewall(r Runner) (FirewallState, error) {
	data, err := r.Run(command(firewall))
	if err != nil {
		return FirewallState{}, moduleError(err)
	}
	return parseFirewall(data)
}

func parseFirewall(data []byte) (FirewallState, error) {
	fields := strings.SplitN(string(data), "\x00", 7)
	if len(fields) < 3 || (fields[1] != "firewalld" && len(fields) != 3) {
		return FirewallState{}, ErrFormat
	}
	state := FirewallState{Backend: fields[1], Rules: []FirewallRule{}, Version: digest(data)}
	if decimal(fields[0], 1, 65535) {
		state.SSHPort = int(number(fields[0]))
	}
	state.Raw = strings.TrimSpace(fields[2])
	switch state.Backend {
	case "firewalld":
		if len(fields) != 6 || !zoneName.MatchString(fields[2]) {
			return FirewallState{}, ErrFormat
		}
		state.Zone = fields[2]
		state.Active = true
		state.Raw = strings.TrimSpace(fields[5])
		items := make(map[string]FirewallRule)
		for index, f := range fields[3:5] {
			for port := range strings.FieldsSeq(f) {
				p, proto, ok := parsePort(port)
				if !ok {
					continue
				}
				r := items[port]
				r.Port = p
				r.Protocol = proto
				r.Policy = "allow"
				r.Source = "any"
				if index == 0 {
					r.Runtime = true
				} else {
					r.Permanent = true
				}
				items[port] = r
			}
		}
		for _, rule := range items {
			state.Rules = append(state.Rules, rule)
		}
		sort.Slice(state.Rules, func(i, j int) bool {
			a, b := state.Rules[i], state.Rules[j]
			if a.Port == b.Port {
				return a.Protocol < b.Protocol
			}
			return a.Port < b.Port
		})
	case "ufw":
		line, _, _ := strings.Cut(state.Raw, "\n")
		state.Active = strings.TrimSpace(line) == "Status: active"
		state.Rules = parseUFW(state.Raw)
	case "nftables", "iptables":
		state.Active = state.Raw != ""
	case "none":
	default:
		return FirewallState{}, ErrFormat
	}
	return state, nil
}

func (a *FirewallChange) Validate(sshPort int) error {
	if !IsSHA256(a.Version) {
		return ErrInput
	}
	return a.validateRule(sshPort)
}

func (a *FirewallChange) validateRule(sshPort int) error {
	if a.Action != "add" && a.Action != "remove" || a.Port < 1 || a.Port > 65535 {
		return ErrInput
	}
	if a.Protocol != "tcp" && a.Protocol != "udp" || a.Policy != "allow" && a.Policy != "deny" {
		return ErrInput
	}
	if a.Protocol == "tcp" && (a.Port == sshPort || a.Port == 22 || a.Port == 11888) {
		return ErrProtected
	}
	source, err := normalizeSource(a.Source)
	if err != nil {
		return err
	}
	a.Source = source
	switch a.Backend {
	case "ufw":
	case "firewalld":
		if source != "any" || a.Policy != "allow" {
			return ErrInput
		}
	default:
		return ErrUnsupported
	}
	return nil
}

func (a FirewallChange) Change() Change {
	return Change{Action: "firewall." + a.Action, Resource: a.Backend + " " + a.Policy + " " + strconv.Itoa(a.Port) + "/" + a.Protocol + " " + a.Source, binding: a.Version}
}

// Reverse the positional encoding at the boundary. Reject any unexpected
// option, non-canonical port or source, and inconsistent firewalld toggles.
func (c Command) firewallWrite(sshPort int) (FirewallChange, error) {
	a := c.args
	var change FirewallChange
	if c.op == changeUFW {
		if !decimal(a[2], 1, 65535) {
			return change, ErrInput
		}
		change.Backend, change.Action = "ufw", a[0]
		change.FirewallRule = FirewallRule{Policy: a[1], Port: int(number(a[2])), Protocol: a[3], Source: a[4]}
	} else {
		port, proto, ok := parsePort(a[1])
		if !ok || strconv.Itoa(port)+"/"+proto != a[1] || !zoneName.MatchString(a[0]) ||
			a[3] != "yes" && a[3] != "no" || a[4] != "yes" && a[4] != "no" || a[3] == "no" && a[4] == "no" {
			return change, ErrInput
		}
		change.Backend, change.Action = "firewalld", a[2]
		change.FirewallRule = FirewallRule{Policy: "allow", Port: port, Protocol: proto, Source: "any"}
	}
	source := change.Source
	if err := change.validateRule(sshPort); err != nil {
		return change, err
	}
	if source != change.Source {
		return change, ErrInput
	}
	return change, nil
}

const ufwChange = `# portal:ufw-change
action=$1
policy=$2
port=$3
proto=$4
source=$5
if [ "$source" = any ]; then
  set -- "$policy" "$port/$proto"
else
  set -- "$policy" from "$source" to any port "$port" proto "$proto"
fi
if [ "$action" = remove ]; then set -- delete "$@"; fi
ufw --dry-run "$@" >/dev/null || exit 73
ufw "$@"`

const firewalldChange = `# portal:firewalld-change
zone=$1
port=$2
action=$3
if [ "$action" = add ]; then undo=remove; else undo=add; fi
if [ "$4" = yes ]; then
  firewall-cmd --zone="$zone" "--$action-port=$port" || exit 73
fi
if [ "$5" = yes ]; then
  if ! firewall-cmd --permanent --zone="$zone" "--$action-port=$port"; then
    if [ "$4" = yes ]; then
      firewall-cmd --zone="$zone" "--$undo-port=$port" || exit 74
    fi
    exit 73
  fi
fi`

func sameRule(a, b FirewallRule) bool {
	return a.Port == b.Port && a.Protocol == b.Protocol && a.Policy == b.Policy && a.Source == b.Source
}

func ChangeFirewall(r Runner, a FirewallChange, sshPort int) error {
	if err := a.Validate(sshPort); err != nil {
		return err
	}
	state, err := Firewall(r)
	if err != nil {
		return err
	}
	cmd, err := a.resolve(state)
	if err != nil {
		return err
	}
	_, err = r.Run(cmd)
	var exit *ExecError
	if errors.As(err, &exit) && exit.Status == 74 {
		return ErrPartial
	}
	return moduleError(err)
}

func (a FirewallChange) resolve(state FirewallState) (Command, error) {
	if state.SSHPort < 1 || state.SSHPort > 65535 {
		return Command{}, ErrProtected
	}
	if err := a.Validate(state.SSHPort); err != nil {
		return Command{}, err
	}
	if state.Backend != a.Backend || state.Version != a.Version {
		return Command{}, ErrChanged
	}
	if !state.Active {
		return Command{}, ErrUnsupported
	}
	var current FirewallRule
	for _, rule := range state.Rules {
		if sameRule(a.FirewallRule, rule) {
			current = rule
			break
		}
	}
	add := a.Action == "add"
	if add && current.Runtime && current.Permanent {
		return Command{}, ErrExists
	}
	if !add && current.Port == 0 {
		return Command{}, ErrChanged
	}
	port := strconv.Itoa(a.Port)
	var cmd Command
	if a.Backend == "ufw" {
		cmd = command(changeUFW, a.Action, a.Policy, port, a.Protocol, a.Source)
	} else {
		flag := func(enabled bool) string {
			if enabled {
				return "yes"
			}
			return "no"
		}
		cmd = command(changeFirewalld, state.Zone, port+"/"+a.Protocol, a.Action, flag(current.Runtime != add), flag(current.Permanent != add))
	}
	return cmd, nil
}
