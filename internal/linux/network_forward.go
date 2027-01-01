package linux

import (
	"net/netip"
	"strconv"
)

// DNAT may publish a port without a host socket. Link a single destination
// to its socket only if one namespace owns that address. Never apply INPUT
// to a forwarded packet or confuse the backend port with its published port.
func (p *firewallSet) publish(n *networkData) {
	owners := 0
	for _, t := range p.tables {
		seen := map[string]bool{}
		for _, h := range t.hooks {
			if h.kind != "prerouting" {
				continue
			}
			var walk func(string, int)
			walk = func(chain string, depth int) {
				if seen[chain] || depth > 16 {
					return
				}
				seen[chain] = true
				for _, r := range t.chains[chain] {
					if r.action == "jump" || r.action == "goto" {
						walk(r.target, depth+1)
					}
					if !r.dnat.IsValid() || len(r.ports) != 1 || r.ports[0].first != r.ports[0].last || r.proto == "" {
						continue
					}
					ip := netip.IPv4Unspecified()
					if r.dnat.Addr().Is6() {
						ip = netip.IPv6Unspecified()
					}
					if len(r.dst) == 1 && r.dst[0].IsSingleIP() {
						ip = r.dst[0].Addr()
					}
					fam := "4"
					if ip.Is6() {
						fam = "6"
					}
					entry := netip.AddrPortFrom(ip, uint16(r.ports[0].first))
					i, ok := n.sockets[socketKey{"", r.proto, "", entry}]
					if !ok {
						if n.listener("", []string{"L", fam, r.proto, entry.String(), "0", "0", "only"}) == nil {
							n.Coverage["listeners"] = Partial
							continue
						}
						i = len(n.Endpoints) - 1
						n.Endpoints[i].Listening = false
					}
					e := &n.Endpoints[i]
					if e.Forward != "" && e.Forward != r.dnat.String() {
						e.Forward = "multiple"
						continue
					}
					e.Forward = r.dnat.String()
					var backend *NetworkEndpoint
					var backendDev string
					matches := 0
					for ns, links := range n.links {
						if ns == "" {
							continue
						}
						for _, l := range links {
							if l.prefix.Addr() == r.dnat.Addr() {
								matches++
								backendDev = l.dev
								backend = n.find(ns, r.proto, r.dnat, l.dev)
							}
						}
					}
					if backend != nil && matches == 1 {
						e.backendNS, e.backendDev = backend.Namespace, backendDev
						e.Evidence = appendEvidence(e.Evidence, "后端网络命名空间 "+backend.Namespace+" · "+strconv.Itoa(backend.Port))
						if !e.Listening && len(e.Owners) == 0 {
							owners += len(backend.Owners)
							if owners <= 16384 {
								e.Owners = backend.Owners
							} else {
								n.Coverage["listeners"] = Partial
							}
						}
					}
				}
			}
			walk(h.name, 0)
		}
	}
}

func (p *firewallSet) forward(f netPacket, to netip.AddrPort, n *networkData, e *NetworkEndpoint) verdict {
	v := p.evaluate("prerouting", f)
	if v.action == "accept" {
		if e.Listening {
			return p.evaluate("input", f)
		}
		return verdict{action: "drop", reason: "未匹配 DNAT"}
	}
	if v.action != "dnat" || v.target != to {
		return verdict{action: "unknown", reason: "DNAT 条件未确认"}
	}
	f.translated = true
	f.dst, f.port, f.out = to.Addr(), int(to.Port()), n.route(to.Addr())
	for _, l := range n.links[""] {
		if l.prefix.Addr() == f.dst {
			return p.evaluate("input", f)
		}
	}
	filter := p.evaluate("forward", f)
	if filter.action != "accept" {
		return filter
	}
	if n.forwarding[f.family] != "1" {
		// Global forwarding may have been overridden on a specific interface.
		return verdict{action: "unknown", reason: "未确认 IPv" + strconv.Itoa(f.family) + " 转发已开启"}
	}
	if tables, ok := n.nsTables[e.backendNS]; ok {
		// The destination sees a new flow, with the original source unless
		// a separate SNAT rule rewrites it on the way out of the host.
		f.in, f.out, f.translated = e.backendDev, "", false
		inner := firewallSet{tables: tables, budget: p.budget}
		inner.known[f.family] = true
		in := inner.evaluate("input", f)
		p.budget = inner.budget
		if in.action != "accept" || in.source != "" {
			in.reason = "后端 " + in.reason
			return in
		}
	}
	if filter.source == "" {
		filter.source = v.source
	}
	return filter
}
