package linux

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

func newNetTable(name string, family int) *netTable {
	return &netTable{name: name, family: family, chains: map[string][]netRule{}}
}

// Only plain address sets have unambiguous membership. Keep missing,
// truncated, expiring and exception-bearing sets indeterminate.
type addressSets map[string][]netip.Prefix

func parseAddressSets(data string) addressSets {
	sets := addressSets{}
	for line := range strings.SplitSeq(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		name := f[1]
		switch f[0] {
		case "create":
			if (f[2] == "hash:net" || f[2] == "hash:ip") && !slices.Contains(f, "timeout") && !slices.Contains(f, "netmask") {
				sets[name] = []netip.Prefix{}
			}
		case "add":
			if _, ok := sets[name]; !ok {
				continue
			}
			prefix, ok := netPrefix(f[2])
			if !ok || len(sets[name]) >= 256 || slices.Contains(f, "nomatch") || slices.Contains(f, "timeout") {
				delete(sets, name)
				continue
			}
			sets[name] = append(sets[name], prefix)
		}
	}
	return sets
}

func parseIPTables(data string, family int, sets addressSets) ([]*netTable, bool) {
	var tables []*netTable
	var t *netTable
	var table string
	for line := range strings.SplitSeq(data, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) > 16384 {
			return nil, false
		}
		if line[0] == '*' {
			if table != "" {
				return nil, false
			}
			table = line[1:]
			if table == "filter" || table == "nat" {
				t = newNetTable("IPv"+strconv.Itoa(family)+" "+table, family)
			}
			continue
		}
		if table == "" {
			return nil, false
		}
		if line == "COMMIT" {
			if t != nil && len(t.hooks) > 0 {
				tables = append(tables, t)
			}
			t = nil
			table = ""
			continue
		}
		if t == nil {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			return nil, false
		}
		if line[0] == ':' {
			name := f[0][1:]
			if _, ok := t.chains[name]; ok || len(name) > 128 {
				return nil, false
			}
			t.chains[name] = nil
			if table == "filter" && (name == "INPUT" || name == "FORWARD") || table == "nat" && name == "PREROUTING" {
				if f[1] != "ACCEPT" && f[1] != "DROP" {
					return nil, false
				}
				t.hooks = append(t.hooks, netHook{name, strings.ToLower(name), strings.ToLower(f[1])})
			}
			continue
		}
		if f[0] != "-A" || len(f) < 3 {
			return nil, false
		}
		if _, ok := t.chains[f[1]]; !ok {
			return nil, false
		}
		r := iptablesRule(f[2:], sets)
		t.chains[f[1]] = append(t.chains[f[1]], r)
	}
	return tables, table == ""
}

func (r *netRule) address(src bool, value string) {
	dst := &r.dst
	if src {
		dst = &r.src
	}
	if prefix, ok := netPrefix(value); ok {
		*dst = append(*dst, prefix)
	} else {
		r.uncertain = true
	}
}

func iptablesRule(args []string, sets addressSets) netRule {
	var r netRule
	for len(args) > 0 {
		neg := args[0] == "!"
		if neg {
			args = args[1:]
		}
		if len(args) < 2 {
			r.uncertain = true
			break
		}
		k, v := args[0], args[1]
		args = args[2:]
		if neg && k != "-i" && k != "-o" {
			r.uncertain = true
			continue
		}
		switch k {
		case "-p", "--protocol":
			switch v {
			case "tcp", "udp":
				r.proto = v
			case "icmp", "ipv6-icmp", "icmpv6", "esp", "ah", "sctp":
				return netRule{action: "skip"}
			case "all":
			default:
				r.uncertain = true
			}
		case "-s", "--source", "-d", "--destination":
			src := k == "-s" || k == "--source"
			if src && len(r.src) > 0 || !src && len(r.dst) > 0 {
				r.uncertain = true
				continue
			}
			r.address(src, v)
		case "-i", "-o":
			if neg {
				v = "!" + v
			}
			if k == "-i" {
				r.in = v
			} else {
				r.out = v
			}
		case "-m":
			switch v {
			case "tcp", "udp", "multiport", "conntrack", "state", "comment", "addrtype", "set":
			default:
				r.uncertain = true
			}
		case "--match-set":
			if len(args) == 0 || args[0] != "src" || len(sets[v]) == 0 || len(r.src) != 0 {
				r.uncertain = true
			} else {
				r.src = sets[v][:len(sets[v]):len(sets[v])]
			}
			if len(args) > 0 {
				args = args[1:]
			}
		case "--comment":
			if strings.HasPrefix(v, "\"") {
				for !strings.HasSuffix(v, "\"") && len(args) > 0 {
					v, args = args[0], args[1:]
				}
			}
		case "--dport", "--dports", "--destination-port", "--destination-ports":
			r.addPorts(v)
		case "--ctstate", "--state":
			states := strings.Split(v, ",")
			if !slices.Contains(states, "NEW") && !slices.Contains(states, "DNAT") {
				return netRule{action: "skip"}
			}
			if !slices.Contains(states, "NEW") {
				r.dnatOnly = true
			}
		case "--dst-type":
			if v != "LOCAL" {
				r.uncertain = true
			}
		case "--reject-with":
		case "--to-destination":
			ap, err := netip.ParseAddrPort(v)
			if err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" {
				r.uncertain = true
			} else {
				r.dnat = ap
			}
		case "-j", "-g":
			switch v {
			case "ACCEPT", "DROP", "RETURN", "DNAT":
				r.action = strings.ToLower(v)
			case "REJECT":
				r.action = "drop"
			case "LOG", "NFLOG", "TRACE":
				return netRule{action: "skip"}
			default:
				r.action, r.target = "jump", v
				if k == "-g" {
					r.action = "goto"
				}
			}
		default:
			r.uncertain = true
		}
	}
	return r
}

// High-level summaries are used only when no kernel input policy is visible.
func ufwTable(raw string, family int) *netTable {
	if !strings.HasPrefix(raw, "Status: active\n") {
		return nil
	}
	t := newNetTable("UFW", family)
	policy := "unknown"
	t.chains["IN"] = nil
	for line := range strings.SplitSeq(raw, "\n") {
		switch {
		case strings.HasPrefix(line, "Default: deny (incoming)"), strings.HasPrefix(line, "Default: reject (incoming)"):
			policy = "drop"
		case strings.HasPrefix(line, "Default: allow (incoming)"):
			policy = "accept"
		}
		base, _, _ := strings.Cut(line, "#")
		f := strings.Fields(base)
		if !slices.Contains(f, "IN") {
			continue
		}
		is6 := slices.Contains(f, "(v6)") || strings.Contains(f[len(f)-1], ":")
		if is6 != (family == 6) {
			continue
		}
		f = slices.DeleteFunc(f, func(s string) bool { return s == "(v6)" })
		var r netRule
		idx := slices.Index(f, "IN")
		if idx < 2 || idx+1 >= len(f) {
			r.uncertain = true
		} else {
			switch f[idx-1] {
			case "ALLOW":
				r.action = "accept"
			case "DENY", "REJECT":
				r.action = "drop"
			default:
				r.uncertain = true
			}
			if f[idx+1] != "Anywhere" {
				r.address(true, f[idx+1])
			}
			if idx+2 != len(f) {
				r.uncertain = true
			}
			if idx == 4 && f[1] == "on" {
				r.in = f[2]
			} else if idx != 2 {
				r.uncertain = true
			}
			if f[0] != "Anywhere" {
				port, proto, _ := strings.Cut(f[0], "/")
				if proto == "tcp" || proto == "udp" {
					r.proto = proto
				} else if proto != "" {
					r.uncertain = true
				}
				r.addPorts(port)
			}
		}
		t.chains["IN"] = append(t.chains["IN"], r)
	}
	if family == 6 && len(t.chains["IN"]) == 0 {
		return nil
	}
	t.hooks = []netHook{{"IN", "input", policy}}
	return t
}

var richPort = regexp.MustCompile(`^rule family="ipv([46])" source address="([0-9a-fA-F:./]+)" port port="([0-9-]+)" protocol="(tcp|udp)" (accept|reject|drop)$`)

func zoneTable(data string, family int) *netTable {
	name, body, ok := strings.Cut(data, "\n")
	if !ok || !zoneName.MatchString(name) {
		return nil
	}
	t := newNetTable("firewalld", family)
	var zone string
	var policy string
	var allow, deny, other []netRule
	unknownService := false
	for line := range strings.SplitSeq(body, "\n") {
		if line == "" {
			continue
		}
		if line[0] != ' ' {
			zone, _, _ = strings.Cut(line, " ")
			// A second active zone invalidates the default-zone approximation.
			if zone != name && strings.Contains(line, "(active)") {
				return nil
			}
			continue
		}
		line = strings.TrimSpace(line)
		k, v, _ := strings.Cut(line, ":")
		v = strings.TrimSpace(v)
		if zone != name {
			if (k == "interfaces" || k == "sources") && v != "" {
				return nil
			}
			continue
		}
		switch k {
		case "target":
			switch v {
			case "default", "DROP", "%%REJECT%%":
				policy = "drop"
			case "ACCEPT":
				policy = "accept"
			default:
				return nil
			}
		case "ports":
			for item := range strings.FieldsSeq(v) {
				port, proto, _ := strings.Cut(item, "/")
				if proto != "tcp" && proto != "udp" {
					unknownService = true
					continue
				}
				r := netRule{proto: proto, action: "accept"}
				r.addPorts(port)
				other = append(other, r)
			}
		case "services", "protocols", "source-ports":
			if v != "" {
				unknownService = true
			}
		default:
			if strings.HasPrefix(line, "rule ") {
				m := richPort.FindStringSubmatch(line)
				if m == nil {
					return nil
				}
				if m[1] != strconv.Itoa(family) {
					continue
				}
				r := netRule{proto: m[4], action: m[5]}
				r.addPorts(m[3])
				r.address(true, m[2])
				if r.action == "accept" {
					allow = append(allow, r)
				} else {
					r.action = "drop"
					deny = append(deny, r)
				}
			}
		}
	}
	if policy == "" {
		return nil
	}
	if unknownService && policy == "drop" {
		policy = "unknown"
	}
	t.chains[name] = append(append(deny, allow...), other...)
	t.hooks = []netHook{{name, "input", policy}}
	return t
}
