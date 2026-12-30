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
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Policy   string `json:"policy"`
	Source   string `json:"source"`
	Family   string `json:"family,omitempty"`
	// UFW only. Empty means the command cannot safely address this row.
	ChangeFamily string `json:"changeFamily,omitempty"`
	Permanent    bool   `json:"permanent"`
	Runtime      bool   `json:"runtime"`
}

type FirewallState struct {
	Backend        string         `json:"backend"`
	Active         bool           `json:"active"`
	Zone           string         `json:"zone"`
	SSHPort        int            `json:"sshPort"`
	UFWFamily      string         `json:"ufwFamily,omitempty"`
	Rules          []FirewallRule `json:"rules"`
	PortRanges     []PortRange    `json:"portRanges,omitempty"`
	UnknownPorts   bool           `json:"unknownPorts,omitempty"`
	PermanentPorts string         `json:"permanentPorts,omitempty"`
	Raw            string         `json:"raw"`
	Version        string         `json:"version"`
}

// A single-port operation must not touch a range in either scope.
type PortRange struct {
	First    int    `json:"first"`
	Last     int    `json:"last"`
	Protocol string `json:"protocol"`
}

var ErrRuleScope = errors.New("ambiguous firewall rule scope")

type FirewallChange struct {
	FirewallRule
	Action  string `json:"action"`
	Backend string `json:"backend"`
	Version string `json:"version"`
}

// Read the single literal IPV6 assignment without sourcing shell code.
// Unknown or contradictory settings cannot authorize a generic UFW rule.
const ufwFamily = `ufw_family() {
  [ -f /etc/default/ufw ] && [ ! -L /etc/default/ufw ] && [ -r /etc/default/ufw ] || { printf unknown; return; }
  family=$(awk '
    /^[[:space:]]*#/ { next }
    /IPV6/ {
      n++
      if ($0 ~ /^IPV6=yes[[:space:]]*$/) value="dual"
      if ($0 ~ /^IPV6=no[[:space:]]*$/) value="ipv4"
    }
    END { if (n == 1 && value != "") print value; else print "unknown" }
  ' /etc/default/ufw 2>/dev/null) || family=unknown
  printf '%s' "$family"
}
`

const firewallRead = `# portal:firewall
` + ufwFamily + `
printf '%s\000' "${SSH_CONNECTION##* }"
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  zone=$(firewall-cmd --get-default-zone) || exit 77
  case "$zone" in ''|[!a-zA-Z0-9_]*|*[!a-zA-Z0-9_.-]*) exit 78;; esac
  [ "${#zone}" -le 63 ] || exit 78
  printf 'firewalld\000%s\000' "$zone"
  firewall-cmd --zone="$zone" --list-ports || exit 77
  printf '\000'
  firewall-cmd --permanent --zone="$zone" --list-ports || exit 77
  printf '\000'
  firewall-cmd --zone="$zone" --list-all || exit 77
elif command -v ufw >/dev/null 2>&1; then
  printf 'ufw\000'
  ufw status verbose || exit 77
  printf '\000'
  ufw_family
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
	if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != n {
		return 0, "", false
	}
	return p, proto, true
}

// firewall-cmd --list-ports includes intervals, even when the other
// configuration has a plain port. An unrecognized token must never be
// interpreted as evidence that a rule is absent.
func (s *FirewallState) otherPort(token string) {
	ports, protocol, ok := strings.Cut(token, "/")
	if ok && (protocol == "sctp" || protocol == "dccp") {
		return // Unsupported protocols cannot overlap TCP or UDP.
	}
	first, last, span := strings.Cut(ports, "-")
	if !span || protocol != "tcp" && protocol != "udp" || !decimal(first, 1, 65535) || !decimal(last, 1, 65535) || number(first) > number(last) {
		s.UnknownPorts = true
		return
	}
	s.PortRanges = append(s.PortRanges, PortRange{int(number(first)), int(number(last)), protocol})
}

func (s FirewallState) ambiguousPort(r FirewallRule) bool {
	if s.UnknownPorts {
		return true
	}
	for _, p := range s.PortRanges {
		if p.Protocol == r.Protocol && p.First <= r.Port && r.Port <= p.Last {
			return true
		}
	}
	return false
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
	if err != nil || ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() {
		return "", ErrInput
	}
	return ip.Unmap().String(), nil
}

// UFW also prints numeric targets for rules that our simple editor cannot
// reproduce (LIMIT, REJECT, ranges, lists, interface restrictions, etc.).
// Never infer that such a port is available for a new policy. A rule with
// no explicit protocol covers both TCP and UDP.
func (s *FirewallState) reserveUFWPorts(target string) {
	ports, protocol, explicit := strings.Cut(target, "/")
	if explicit && protocol != "tcp" && protocol != "udp" {
		return
	}
	if !explicit {
		if _, err := netip.ParseAddr(ports); err == nil {
			return // A destination address, not a port list.
		}
	}
	for _, c := range ports {
		if c != ',' && c != ':' && (c < '0' || c > '9') {
			return // Heading, service name or application profile.
		}
	}
	for interval := range strings.SplitSeq(ports, ",") {
		first, last, span := strings.Cut(interval, ":")
		if !span {
			last = first
		}
		if !decimal(first, 1, 65535) || !decimal(last, 1, 65535) || number(first) > number(last) || len(s.PortRanges) >= 4096 {
			s.UnknownPorts = true
			return
		}
		for _, proto := range []string{"tcp", "udp"} {
			if !explicit || protocol == proto {
				s.PortRanges = append(s.PortRanges, PortRange{int(number(first)), int(number(last)), proto})
			}
		}
	}
}

// A generic UFW command affects every enabled family. Keep distinct rows
// and allow only an exact group (one IPv4 and, if enabled, one IPv6 rule).
// Never address a rule by its transient position in the list.
func (s *FirewallState) parseUFW() {
	type key struct {
		port                  int
		proto, policy, source string
	}
	type families struct {
		v4, v6    int
		ambiguous bool
	}
	rules := []FirewallRule{}
	groups := map[key]families{}
	for line := range strings.SplitSeq(s.Raw, "\n") {
		if len(line) > 4096 {
			s.UnknownPorts = true
			continue
		}
		base, _, comment := strings.Cut(line, "#")
		f := strings.Fields(base)
		if len(f) == 0 {
			continue
		}
		target := f[0]
		if len(f) < 4 {
			s.reserveUFWPorts(target)
			continue
		}
		to6 := f[1] == "(v6)"
		if to6 {
			f = f[1:]
		}
		from6 := f[len(f)-1] == "(v6)"
		if from6 {
			f = f[:len(f)-1]
		}
		if len(f) >= 3 && (f[2] == "OUT" || f[2] == "FWD") {
			continue
		}
		p, proto, ok := parsePort(target)
		if !ok || len(f) != 4 || f[2] != "IN" || (f[1] != "ALLOW" && f[1] != "DENY") {
			s.reserveUFWPorts(target)
			continue
		}
		source, err := normalizeSource(f[3])
		if err != nil {
			s.reserveUFWPorts(target)
			continue
		}
		r := FirewallRule{Port: p, Protocol: proto, Policy: strings.ToLower(f[1]), Source: source, Runtime: true, Permanent: true, Family: "ipv4"}
		k := key{p, proto, r.Policy, source}
		group := groups[k]
		// Comments and inconsistent family markers are deliberately read-only.
		if comment || source == "any" && (to6 != from6 || f[3] != "Anywhere") ||
			source != "any" && (to6 || from6) && !strings.Contains(source, ":") {
			group.ambiguous = true
		}
		if to6 || from6 || strings.Contains(source, ":") {
			r.Family = "ipv6"
			group.v6++
		} else {
			group.v4++
		}
		groups[k] = group
		rules = append(rules, r)
	}
	for i, r := range rules {
		g := groups[key{r.Port, r.Protocol, r.Policy, r.Source}]
		if g.ambiguous {
			continue
		}
		if r.Source == "any" {
			if g.v4 == 1 && (s.UFWFamily == "dual" && g.v6 == 1 || s.UFWFamily == "ipv4" && g.v6 == 0) {
				rules[i].ChangeFamily = s.UFWFamily
			}
		} else if g.v4+g.v6 == 1 && (r.Family == "ipv4" || s.UFWFamily == "dual") {
			rules[i].ChangeFamily = r.Family
		}
	}
	s.Rules = rules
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
	if len(fields) < 3 || len(fields) != 3 && fields[1] != "firewalld" && !(fields[1] == "ufw" && len(fields) == 4) {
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
		state.PermanentPorts = strings.TrimSpace(fields[4])
		items := make(map[string]FirewallRule)
		for index, f := range fields[3:5] {
			for port := range strings.FieldsSeq(f) {
				p, proto, ok := parsePort(port)
				if !ok {
					state.otherPort(port)
					continue
				}
				r := items[port]
				if index == 0 && r.Runtime || index == 1 && r.Permanent {
					state.UnknownPorts = true
				}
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
		if len(fields) == 4 {
			switch fields[3] {
			case "ipv4", "dual":
				state.UFWFamily = fields[3]
			case "unknown":
			default:
				return FirewallState{}, ErrFormat
			}
		}
		state.parseUFW()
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
		if source == "any" {
			if a.Family != "dual" && a.Family != "ipv4" {
				return ErrInput
			}
		} else {
			family := "ipv4"
			if strings.Contains(source, ":") {
				family = "ipv6"
			}
			if a.Family != "" && a.Family != family {
				return ErrInput
			}
			a.Family = family
		}
	case "firewalld":
		if source != "any" || a.Policy != "allow" || a.Family != "" {
			return ErrInput
		}
	default:
		return ErrUnsupported
	}
	return nil
}

func (a FirewallChange) Change() Change {
	resource := a.Backend + " " + a.Policy + " " + strconv.Itoa(a.Port) + "/" + a.Protocol + " " + a.Source
	if a.Family != "" {
		resource += " " + a.Family
	}
	return Change{Action: "firewall." + a.Action, Resource: resource, binding: a.Version}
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
		change.FirewallRule = FirewallRule{Policy: a[1], Port: int(number(a[2])), Protocol: a[3], Source: a[4], Family: a[5]}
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
	if source != change.Source || c.op == changeUFW && change.Family != a[5] {
		return change, ErrInput
	}
	return change, nil
}

const ufwChange = `# portal:ufw-change
` + ufwFamily + `
family=$6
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
if [ "$source" = any ] && [ "$(ufw_family)" != "$family" ]; then exit 73; fi
ufw "$@" || exit 74`

const firewalldChange = `# portal:firewalld-change
zone=$1
port=$2
action=$3
if [ "$4" = yes ]; then
  firewall-cmd --zone="$zone" "--$action-port=$port" || exit 74
fi
if [ "$5" = yes ]; then
  firewall-cmd --permanent --zone="$zone" "--$action-port=$port" || exit 74
fi`

func sameRule(a, b FirewallRule) bool {
	return a.Port == b.Port && a.Protocol == b.Protocol && a.Policy == b.Policy && a.Source == b.Source
}

// FirewallMismatch reports only observed presence. A successful command
// does not prove which actor changed either configuration.
type FirewallMismatch struct {
	Runtime, Permanent bool
}

func (e *FirewallMismatch) Error() string { return "firewalld result requires review" }
func (e *FirewallMismatch) Unwrap() error { return ErrPartial }

func (a FirewallChange) plan(r Runner, sshPort int) (Command, error) {
	if err := a.Validate(sshPort); err != nil {
		return Command{}, err
	}
	state, err := Firewall(r)
	if err != nil {
		return Command{}, err
	}
	return a.resolve(state)
}

func ChangeFirewall(r Runner, a FirewallChange, sshPort int) error {
	cmd, err := a.plan(r, sshPort)
	if err != nil {
		return err
	}
	_, err = r.Run(cmd)
	var exit *ExecError
	if err != nil && (!errors.As(err, &exit) || exit.Status != 74) {
		return moduleError(err)
	}
	// A non-zero result can still leave live changes. Never send an
	// inverse operation. Re-read both scopes on this uncached lease.
	after, readErr := Firewall(r)
	if readErr != nil || after.Backend != a.Backend || !after.Active || after.SSHPort == 0 || after.ambiguousPort(a.FirewallRule) {
		return ErrUncertain
	}
	if a.Backend == "ufw" && (a.Source == "any" && after.UFWFamily != cmd.args[5] || cmd.args[5] == "ipv6" && after.UFWFamily != "dual") {
		return ErrUncertain
	}
	want := a.Action == "add"
	var found FirewallRule
	for _, rule := range after.Rules {
		if sameRule(a.FirewallRule, rule) {
			found = rule
			break
		}
	}
	if a.Backend == "firewalld" {
		if after.Zone != cmd.args[0] {
			return ErrUncertain
		}
		if err != nil || found.Runtime != want || found.Permanent != want {
			return &FirewallMismatch{Runtime: found.Runtime, Permanent: found.Permanent}
		}
	} else if err != nil || found.Runtime != want || want && found.ChangeFamily != cmd.args[5] {
		return ErrPartial
	}
	return nil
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
	if state.ambiguousPort(a.FirewallRule) {
		return Command{}, ErrRuleScope
	}
	if a.Backend == "ufw" && (a.Source == "any" && a.Family != state.UFWFamily ||
		a.Family == "ipv6" && state.UFWFamily != "dual") {
		return Command{}, ErrProtected
	}
	var current FirewallRule
	for _, rule := range state.Rules {
		if a.Backend == "ufw" && a.Action == "add" && rule.Port == a.Port && rule.Protocol == a.Protocol &&
			rule.Source == a.Source && rule.Policy != a.Policy {
			// A new policy for the same endpoint can replace an existing
			// rule. Adding a rule does not confirm such a replacement.
			return Command{}, ErrRuleScope
		}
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
		if !add && current.ChangeFamily != a.Family {
			return Command{}, ErrProtected
		}
		cmd = command(changeUFW, a.Action, a.Policy, port, a.Protocol, a.Source, a.Family)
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
