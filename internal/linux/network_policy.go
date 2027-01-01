package linux

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Model the first packet of a new inbound flow. Firewall readers share the
// same ordered-chain evaluator. A potentially matching unsupported condition
// is never silently discarded.
type netRule struct {
	family         int
	proto, in, out string
	src, dst       []netip.Prefix
	ports          []portSpan
	action, target string
	dnat           netip.AddrPort
	uncertain      bool
	dnatOnly       bool
}

type portSpan struct{ first, last int }

type netHook struct {
	name, kind, policy string
}

type netTable struct {
	name   string
	family int
	hooks  []netHook
	chains map[string][]netRule
}

type firewallSet struct {
	tables []*netTable
	known  [7]bool
	budget int
}

type netPacket struct {
	family         int
	proto, in, out string
	port           int
	src, dst       netip.Addr
	translated     bool
}

type verdict struct {
	action, reason, source string
	target                 netip.AddrPort
}

func (n *networkData) policies(raw map[string]string) *firewallSet {
	p := &firewallSet{budget: 12_000_000}
	var invalid [7]bool
	add := func(name string, tables []*netTable) {
		p.tables = append(p.tables, tables...)
		n.Policies = append(n.Policies, name)
	}
	var sets addressSets
	if n.Coverage["ipset"] == Complete {
		sets = parseAddressSets(raw["ipset"])
	}
	for _, family := range []int{4, 6} {
		key, name := "ipv4", "iptables"
		if family == 6 {
			key, name = "ipv6", "ip6tables"
		}
		if n.Coverage[key] != Complete {
			continue
		}
		tables, ok := parseIPTables(raw[key], family, sets)
		if !ok {
			n.Coverage[key] = Invalid
			invalid[family] = true
			continue
		}
		if len(tables) > 0 {
			add(name, tables)
			for _, t := range tables {
				for _, h := range t.hooks {
					if h.kind == "input" {
						p.known[family] = true
					}
				}
			}
		}
	}
	nftRead := false
	if n.Coverage["nft"] == Complete {
		tables, ok := parseNFT(raw["nft"])
		if ok {
			add("nftables", tables)
			nftRead = true
			for _, t := range tables {
				for _, h := range t.hooks {
					if h.kind != "input" {
						continue
					}
					if t.family != 6 {
						p.known[4] = true
					}
					if t.family != 4 {
						p.known[6] = true
					}
				}
			}
		} else {
			n.Coverage["nft"] = Invalid
			invalid[4], invalid[6] = true, true
		}
	}
	for _, family := range []int{4, 6} {
		key := "ipv" + strconv.Itoa(family)
		if invalid[family] || n.Coverage["nft"] == Partial || n.Coverage[key] == Partial {
			p.known[family] = false
			continue
		}
		if p.known[family] {
			continue
		}
		p.known[family] = nftRead
		if n.Coverage["ufw"] == Complete {
			if t := ufwTable(raw["ufw"], family); t != nil {
				add("UFW · IPv"+strconv.Itoa(family), []*netTable{t})
				p.known[family] = true
				continue
			}
		}
		if n.Coverage["firewalld"] == Complete {
			if t := zoneTable(raw["firewalld"], family); t != nil {
				add("firewalld · IPv"+strconv.Itoa(family), []*netTable{t})
				p.known[family] = true
			}
		}
	}
	return p
}

func netPrefix(s string) (netip.Prefix, bool) {
	if ip, err := netip.ParseAddr(s); err == nil && ip.Zone() == "" && !ip.Is4In6() {
		return netip.PrefixFrom(ip, ip.BitLen()), true
	}
	p, err := netip.ParsePrefix(s)
	return p.Masked(), err == nil && !p.Addr().Is4In6()
}

func (r *netRule) addPorts(list string) {
	for s := range strings.SplitSeq(list, ",") {
		a, b, span := strings.Cut(strings.ReplaceAll(s, "-", ":"), ":")
		if !span {
			b = a
		}
		if !decimal(a, 1, 65535) || !decimal(b, 1, 65535) || number(a) > number(b) || len(r.ports) >= 256 {
			r.uncertain = true
			r.ports = nil
			return
		}
		r.ports = append(r.ports, portSpan{int(number(a)), int(number(b))})
	}
}

func (r *netRule) matchesPort(proto string, port int, family int) bool {
	return (r.family == 0 || family == r.family) && (r.proto == "" || r.proto == proto) &&
		(len(r.ports) == 0 || slices.ContainsFunc(r.ports, func(s portSpan) bool { return s.first <= port && port <= s.last }))
}

func deviceMatches(want, dev string) bool {
	if want == "lo" && dev == "" {
		return false
	}
	if want == "" || dev == "" {
		return true
	}
	neg := strings.HasPrefix(want, "!")
	want = strings.TrimPrefix(want, "!")
	match := dev == want || strings.HasSuffix(want, "+") && strings.HasPrefix(dev, strings.TrimSuffix(want, "+"))
	return match != neg
}

func (p *firewallSet) chain(t *netTable, name string, f netPacket, depth int) verdict {
	rules, ok := t.chains[name]
	if !ok || depth > 16 || p.budget <= 0 {
		return verdict{action: "unknown", reason: "链未解析或超出分析上限"}
	}
	p.budget--
	for i, r := range rules {
		p.budget -= 1 + len(r.src) + len(r.dst) + len(r.ports)
		if p.budget <= 0 {
			return verdict{action: "unknown", reason: "超出分析上限"}
		}
		if r.action == "skip" || r.dnatOnly && !f.translated || !r.matchesPort(f.proto, f.port, f.family) || !deviceMatches(r.in, f.in) || !deviceMatches(r.out, f.out) {
			continue
		}
		if len(r.dst) > 0 && !slices.ContainsFunc(r.dst, func(a netip.Prefix) bool { return a.Contains(f.dst) }) && !f.dst.IsUnspecified() {
			continue
		}
		src := ""
		if len(r.src) > 0 {
			idx := slices.IndexFunc(r.src, func(a netip.Prefix) bool { return a.Contains(f.src) })
			if idx < 0 {
				continue
			}
			prefix := r.src[idx]
			if prefix.Bits() != 0 {
				src = prefix.String()
			}
		}
		reason := t.name + " · " + name + " #" + strconv.Itoa(i+1)
		if r.uncertain || r.in != "" && f.in == "" || r.out != "" && f.out == "" || len(r.dst) > 0 && f.dst.IsUnspecified() {
			return verdict{action: "unknown", reason: reason}
		}
		switch r.action {
		case "jump", "goto":
			v := p.chain(t, r.target, f, depth+1)
			if v.action == "return" && r.action == "jump" {
				continue
			}
			if v.source == "" {
				v.source = src
			}
			return v
		case "accept", "drop", "return", "dnat":
			return verdict{r.action, reason, src, r.dnat}
		default:
			return verdict{action: "unknown", reason: reason}
		}
	}
	return verdict{action: "return"}
}

// An accept in one base chain cannot override a drop in a later chain.
func (p *firewallSet) evaluate(kind string, f netPacket) verdict {
	if !p.known[f.family] {
		return verdict{action: "unknown", reason: "没有可用的 IPv" + strconv.Itoa(f.family) + " 防火墙证据"}
	}
	result := verdict{action: "accept", reason: "未发现入站过滤链"}
	found := false
	for _, t := range p.tables {
		p.budget--
		if p.budget <= 0 {
			return verdict{action: "unknown", reason: "超出分析上限"}
		}
		if t.family != 0 && t.family != f.family {
			continue
		}
		for _, h := range t.hooks {
			p.budget--
			if p.budget <= 0 {
				return verdict{action: "unknown", reason: "超出分析上限"}
			}
			if h.kind != kind {
				continue
			}
			found = true
			v := p.chain(t, h.name, f, 0)
			if v.action == "return" {
				v = verdict{action: h.policy, reason: t.name + " · " + h.name + " 默认策略"}
			}
			if v.action == "drop" {
				return v
			}
			switch {
			case result.action == "dnat" && v.action == "dnat" && v.target != result.target:
				return verdict{action: "unknown", reason: "多个 DNAT 目标"}
			case v.action == "unknown", result.action == "accept" && (result.source == "" || v.source != "" || v.action == "dnat"):
				result = v
			}
		}
	}
	if !found && kind != "input" {
		return verdict{action: "unknown", reason: "转发链不可见"}
	}
	return result
}

var localNetworks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
}

func privateSource(ip netip.Addr, links []netLink) bool {
	return slices.ContainsFunc(localNetworks, func(a netip.Prefix) bool { return a.Contains(ip) }) ||
		slices.ContainsFunc(links, func(l netLink) bool { return l.prefix.Bits() > 0 && l.prefix.Contains(ip) })
}

func directPublic(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !privateSource(ip, nil)
}

// Split the address space at every CIDR start and end. Membership of every
// source test is constant between adjacent boundaries, including /32 or /128
// exceptions inside a larger deny. No addresses are contacted.
func addBoundaries(points []netip.Addr, prefix netip.Prefix) []netip.Addr {
	first := prefix.Masked().Addr()
	b := first.AsSlice()
	for bit := prefix.Bits(); bit < first.BitLen(); bit++ {
		b[bit/8] |= 128 >> uint(bit%8)
	}
	last, _ := netip.AddrFromSlice(b)
	points = append(points, first)
	if next := last.Next(); next.IsValid() {
		points = append(points, next)
	}
	return points
}

func (p *firewallSet) boundaries(n *networkData, f netPacket, forward netip.AddrPort, backendNS string) []netip.Addr {
	var points []netip.Addr
	for _, block := range []string{"0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/3", "::/127", "ff00::/8"} {
		points = addBoundaries(points, netip.MustParsePrefix(block))
	}
	for _, block := range localNetworks {
		points = addBoundaries(points, block)
	}
	for _, list := range [][]netLink{n.links[""], n.routes} {
		for _, l := range list {
			points = addBoundaries(points, l.prefix)
		}
	}
	for _, t := range append(slices.Clip(p.tables), n.nsTables[backendNS]...) {
		p.budget--
		if p.budget <= 0 {
			return nil
		}
		if t.family != 0 && t.family != f.family {
			continue
		}
		for _, chain := range t.chains {
			p.budget--
			if p.budget <= 0 {
				return nil
			}
			for _, r := range chain {
				p.budget -= 1 + len(r.ports)
				if p.budget <= 0 {
					return nil
				}
				if !r.matchesPort(f.proto, f.port, f.family) && (!forward.IsValid() || !r.matchesPort(f.proto, int(forward.Port()), f.family)) {
					continue
				}
				for _, block := range r.src {
					points = addBoundaries(points, block)
					if len(points) > 4096 {
						return nil
					}
				}
			}
		}
	}
	slices.SortFunc(points, netip.Addr.Compare)
	return slices.Compact(points)
}

func (n *networkData) route(ip netip.Addr) string {
	best, dev := -1, ""
	for _, list := range [][]netLink{n.links[""], n.routes} {
		for _, l := range list {
			if !l.prefix.Contains(ip) {
				continue
			}
			if l.prefix.Bits() > best {
				best, dev = l.prefix.Bits(), l.dev
			} else if l.prefix.Bits() == best && dev != l.dev {
				dev = ""
			}
		}
	}
	return dev
}

func appendEvidence(rows []string, reason string) []string {
	if reason != "" && len(rows) < 12 && !slices.Contains(rows, reason) {
		return append(rows, reason)
	}
	return rows
}

type reach struct{ allow, deny, unknown bool }

func (r reach) state() string {
	switch {
	case r.allow && (r.deny || r.unknown):
		return "limited"
	case r.allow:
		return "open"
	case r.unknown:
		return "unknown"
	case r.deny:
		return "blocked"
	default:
		return "unbound"
	}
}

func (e *NetworkEndpoint) record(r *reach, v verdict) {
	switch v.action {
	case "accept":
		r.allow = true
		e.Sources = appendEvidence(e.Sources, v.source)
		e.Evidence = appendEvidence(e.Evidence, v.reason+" · 放行")
	case "drop":
		r.deny = true
		e.Evidence = appendEvidence(e.Evidence, v.reason+" · 拒绝")
	default:
		r.unknown = true
		e.Evidence = appendEvidence(e.Evidence, v.reason+" · 待确认")
	}
}

func (p *firewallSet) assess(e *NetworkEndpoint, n *networkData) {
	addr := netip.MustParseAddr(e.Address)
	if addr.IsLoopback() || e.Device == "lo" {
		e.External, e.Internal = "local", "local"
		e.Evidence = []string{"仅绑定回环地址或设备"}
		return
	}
	if e.Forward == "multiple" {
		e.External, e.Internal = "unknown", "unknown"
		if !e.Listening {
			e.Owners = []SocketOwner{}
		}
		e.Evidence = []string{"多个转发目标，无法确认唯一后端"}
		return
	}
	if e.Namespace != "" {
		if tables, ok := n.nsTables[e.Namespace]; ok && len(n.links[e.Namespace]) > 0 {
			inner := firewallSet{tables: tables, budget: p.budget}
			inner.known[4], inner.known[6] = true, true
			node := networkData{links: map[string][]netLink{"": n.links[e.Namespace]}}
			node.Coverage = map[string]Coverage{"addresses": Complete}
			e.Evidence = []string{"按当前网络命名空间的地址和 nftables 推断，宿主机发布入口另列"}
			inner.assessBinding(e, &node, addr)
			p.budget = inner.budget
			return
		}
		e.External, e.Internal = "unbound", "unknown"
		if len(n.links[e.Namespace]) == 0 {
			e.External = "unknown"
		}
		for _, l := range n.links[e.Namespace] {
			if directPublic(l.prefix.Addr()) && (addr.IsUnspecified() || l.prefix.Addr() == addr) {
				e.External = "unknown"
			}
		}
		e.Evidence = []string{"独立网络命名空间，内部策略不可见。发布入口按宿主机转发规则另列"}
		return
	}
	p.assessBinding(e, n, addr)
}

func (p *firewallSet) assessBinding(e *NetworkEndpoint, n *networkData, addr netip.Addr) {
	var lan, wan reach
	forward, _ := netip.ParseAddrPort(e.Forward)
	families := []int{4}
	if addr.Is6() {
		families = []int{6}
		if e.Dual {
			families = append(families, 4)
		}
		if e.uncertainDual {
			lan.unknown, wan.unknown = true, true
			e.Evidence = appendEvidence(e.Evidence, "无法确认 IPv4 双栈监听")
		}
	}
	for _, family := range families {
		f := netPacket{family: family, proto: e.Protocol, port: e.Port}
		var dest []netip.Addr
		if addr.IsUnspecified() {
			for _, l := range n.links[""] {
				ip := l.prefix.Addr()
				if ip.Is4() == (family == 4) && !ip.IsLoopback() && (e.Device == "" || l.dev == e.Device) && !slices.Contains(dest, ip) {
					dest = append(dest, ip)
				}
			}
			if len(dest) == 0 {
				if n.Coverage["addresses"] == Complete && len(n.links[""]) > 0 {
					continue
				}
				if family == 4 {
					dest = []netip.Addr{netip.IPv4Unspecified()}
				} else {
					dest = []netip.Addr{netip.IPv6Unspecified()}
				}
			}
		} else {
			dest = []netip.Addr{addr}
		}
		points := p.boundaries(n, f, forward, e.backendNS)
		if len(points) == 0 {
			e.record(&lan, verdict{action: "unknown", reason: "超出分析上限"})
			wan.unknown = true
			continue
		}
		for _, ip := range dest {
			f.dst = ip
			for _, src := range points {
				if src.Is4() != (family == 4) || src.IsLoopback() || src.IsUnspecified() || src.IsMulticast() ||
					src.Is4() && (src.As4()[0] == 0 || src.As4()[0] >= 224) {
					continue
				}
				p.budget -= 1 + len(n.links[""]) + len(n.routes)
				if p.budget <= 0 {
					lan.unknown, wan.unknown = true, true
					e.Evidence = appendEvidence(e.Evidence, "超出分析上限")
					break
				}
				f.src, f.in = src, n.route(src)
				if e.Device != "" && f.in != "" && e.Device != f.in {
					continue
				}
				internal := n.internalSource(src, "")
				if !internal && !ip.IsUnspecified() && !directPublic(ip) {
					continue
				}
				var v verdict
				if forward.IsValid() {
					v = p.forward(f, forward, n, e)
				} else {
					v = p.evaluate("input", f)
				}
				if v.action == "accept" && (!internal && ip.IsUnspecified() || e.Device != "" && f.in == "") {
					v = verdict{action: "unknown", reason: "缺少地址或接口证据"}
				}
				if internal {
					e.record(&lan, v)
				} else {
					e.record(&wan, v)
				}
			}
		}
	}
	e.Internal, e.External = lan.state(), wan.state()
	if e.External == "unbound" {
		e.Evidence = appendEvidence(e.Evidence, "未绑定可见公网地址，上游 NAT 需另查")
	}
}
