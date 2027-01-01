package linux

import (
	"bytes"
	_ "embed"
	"encoding/hex"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

//go:embed network.sh
var networkScript string

type NetworkReport struct {
	Endpoints []NetworkEndpoint   `json:"endpoints"`
	Coverage  map[string]Coverage `json:"coverage"`
	Policies  []string            `json:"policies"`
}

type NetworkEndpoint struct {
	Protocol      string         `json:"protocol"`
	Address       string         `json:"address"`
	Port          int            `json:"port"`
	Device        string         `json:"device,omitempty"`
	Namespace     string         `json:"namespace,omitempty"`
	Dual          bool           `json:"dual,omitempty"`
	Listening     bool           `json:"listening"`
	ReceiveQ      uint64         `json:"receiveQ"`
	SendQ         uint64         `json:"sendQ"`
	NoQueues      bool           `json:"noQueues,omitempty"`
	Owners        []SocketOwner  `json:"owners"`
	Traffic       *SocketTraffic `json:"traffic,omitempty"`
	Forward       string         `json:"forward,omitempty"`
	External      string         `json:"external"`
	Internal      string         `json:"internal"`
	Sources       []string       `json:"sources,omitempty"`
	Evidence      []string       `json:"evidence,omitempty"`
	uncertainDual bool
	backendNS     string
	backendDev    string
}

type SocketOwner struct {
	PID     uint64 `json:"pid"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type SocketTraffic struct {
	Internal int     `json:"internal"`
	External int     `json:"external"`
	Local    int     `json:"local"`
	Received *uint64 `json:"received,omitempty"`
	Sent     *uint64 `json:"sent,omitempty"`
	Download *uint64 `json:"download,omitempty"`
	Upload   *uint64 `json:"upload,omitempty"`
}

type socketKey struct {
	ns, proto, dev string
	addr           netip.AddrPort
}

type networkData struct {
	NetworkReport
	boot       string
	sockets    map[socketKey]int
	links      map[string][]netLink
	routes     []netLink
	forwarding [7]string
	onLink     []netip.Prefix
	flowRows   []string
	nsTables   map[string][]*netTable
}

type netLink struct {
	dev    string
	prefix netip.Prefix
}

func Network(r Runner) (NetworkReport, error) {
	out, err := r.Run(command(network))
	if err != nil {
		return NetworkReport{}, moduleError(err)
	}
	return parseNetwork(out)
}

var netSections = [...]string{"boot", "listeners", "addresses", "routes", "tcp", "udp", "namespaces", "nft", "ipv4", "ipv6", "ufw", "firewalld", "ipset"}

func parseNetwork(out []byte) (NetworkReport, error) {
	if len(out) > 8<<20 {
		return NetworkReport{}, ErrTooLarge
	}
	parts := bytes.SplitN(out, []byte{0}, len(netSections)+1)
	if len(parts) != len(netSections)+1 || string(parts[len(netSections)]) != "end" {
		return NetworkReport{}, ErrFormat
	}
	n := networkData{
		NetworkReport: NetworkReport{Endpoints: []NetworkEndpoint{}, Coverage: map[string]Coverage{}, Policies: []string{}},
		sockets:       map[socketKey]int{}, links: map[string][]netLink{}, nsTables: map[string][]*netTable{},
	}
	raw := map[string]string{}
	for i, key := range netSections {
		body, trailer, ok := strings.Cut(string(parts[i]), "\n#exit ")
		status := Invalid
		if !ok || !strings.HasSuffix(trailer, "\n") {
			// A byte cap cut the stream. Never evaluate an incomplete ruleset.
			status = Partial
			body = body[:strings.LastIndexByte(body, '\n')+1]
		} else {
			switch trailer {
			case "0\n":
				status = Complete
			case "10\n":
				status = Partial
			case "77\n":
				status = Denied
			case "127\n":
				status = Missing
			}
		}
		n.Coverage[key] = status
		if status == Complete || status == Partial {
			raw[key] = body
		}
	}
	if n.Coverage["listeners"] == Missing {
		return NetworkReport{}, ErrUnsupported
	}
	if n.Coverage["listeners"] != Complete && n.Coverage["listeners"] != Partial {
		return NetworkReport{}, ErrFormat
	}
	n.boot = strings.TrimSpace(raw["boot"])
	if !bootIDPattern.MatchString(n.boot) {
		n.boot = ""
		if n.Coverage["boot"] == Complete {
			n.Coverage["boot"] = Invalid
		}
	}
	n.readRows("addresses", raw["addresses"])
	n.readRoutes(raw["routes"])
	n.readRows("listeners", raw["listeners"])
	n.readRows("namespaces", raw["namespaces"])
	p := n.policies(raw)
	p.publish(&n)
	for i := range n.Endpoints {
		e := &n.Endpoints[i]
		p.assess(e, &n)
		key := e.Protocol
		if e.Namespace != "" {
			key = "namespaces"
		}
		if n.Coverage[key] == Complete && (e.Protocol == "tcp" && e.Listening || e.Protocol == "udp" && e.Namespace == "" && n.Coverage["addresses"] == Complete) {
			e.Traffic = &SocketTraffic{}
		}
	}
	for _, row := range n.flowRows {
		ns, data, _ := strings.Cut(row, " ")
		n.flow(ns, data, "namespaces")
	}
	for _, key := range []string{"tcp", "udp"} {
		for line := range strings.SplitSeq(raw[key], "\n") {
			if line != "" {
				n.flow("", line, key)
			}
		}
	}
	slices.SortFunc(n.Endpoints, func(a, b NetworkEndpoint) int {
		if a.Port != b.Port {
			return a.Port - b.Port
		}
		if x := strings.Compare(a.Protocol, b.Protocol); x != 0 {
			return x
		}
		if x := strings.Compare(a.Namespace, b.Namespace); x != 0 {
			return x
		}
		if x := strings.Compare(a.Address, b.Address); x != 0 {
			return x
		}
		return strings.Compare(a.Device, b.Device)
	})
	return n.NetworkReport, nil
}

var devicePattern = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,32}$`)

func (n *networkData) readRoutes(data string) {
	for line := range strings.SplitSeq(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		if f[0] == "forward" && (f[1] == "4" || f[1] == "6") && (f[2] == "1" || f[2] == "0") {
			n.forwarding[number(f[1])] = f[2]
			continue
		}
		routeFamily := ""
		if f[0] == "-4" || f[0] == "-6" {
			routeFamily = f[0]
			f = f[1:]
		}
		idx := slices.Index(f, "dev")
		if idx < 1 || idx+1 >= len(f) || !devicePattern.MatchString(f[idx+1]) {
			continue
		}
		dev := f[idx+1]
		if len(n.routes) >= 256 {
			n.Coverage["routes"] = Partial
			break
		}
		if f[0] == "default" {
			for _, l := range n.links[""] {
				if l.dev == dev && (routeFamily == "" || (routeFamily == "-4") == l.prefix.Addr().Is4()) {
					route := netLink{dev, netip.PrefixFrom(l.prefix.Addr(), 0).Masked()}
					if !slices.Contains(n.routes, route) {
						n.routes = append(n.routes, route)
					}
				}
			}
		} else if prefix, err := netip.ParsePrefix(f[0]); err == nil && prefix.Bits() > 0 {
			n.routes = append(n.routes, netLink{dev, prefix})
			if !slices.Contains(f, "via") && slices.Contains(f, "link") && len(n.onLink) < 256 {
				n.onLink = append(n.onLink, prefix.Masked())
			}
		}
	}
}

func (n *networkData) internalSource(ip netip.Addr, ns string) bool {
	return privateSource(ip, n.links[ns]) || ns == "" && slices.ContainsFunc(n.onLink, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func (n *networkData) readRows(key, data string) {
	var current *NetworkEndpoint
	ns := ""
	for line := range strings.SplitSeq(data, "\n") {
		if line == "" {
			continue
		}
		if ns != "" && strings.HasPrefix(line, "F ") && len(line) < 49155 {
			current = nil
			if tables, ok := parseNFT(line[2:]); ok {
				n.nsTables[ns] = tables
			}
			continue
		}
		if len(line) > 512 {
			current = nil
			n.Coverage[key] = Partial
			continue
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] != "P" {
			current = nil
		}
		switch {
		case f[0] == "N" && key == "namespaces" && len(f) == 2 && decimal(f[1], 1, 1<<62):
			if _, ok := n.links[f[1]]; ok || len(n.links) > 24 {
				n.Coverage[key] = Partial
				return
			}
			ns = f[1]
			n.links[ns] = nil
			continue
		case f[0] == "A" && (key == "addresses" || ns != "") && len(f) == 3 && devicePattern.MatchString(f[1]):
			if prefix, err := netip.ParsePrefix(f[2]); err == nil && len(n.links[ns]) < 256 {
				n.links[ns] = append(n.links[ns], netLink{f[1], prefix})
				continue
			}
		case f[0] == "K" && (key == "listeners" || ns != "") && len(f) == 4:
			if row := procSocket(f); row != nil {
				if e := n.listener(ns, row); e != nil {
					e.NoQueues = true
				}
			}
			n.Coverage[key] = Partial
			continue
		case f[0] == "L" && (key == "listeners" || ns != "") && len(f) == 7:
			current = n.listener(ns, f)
			if current != nil {
				continue
			}
		case f[0] == "P" && current != nil && len(f) >= 3 && decimal(f[1], 1, 1<<31-1):
			pid := number(f[1])
			if slices.ContainsFunc(current.Owners, func(o SocketOwner) bool { return o.PID == pid }) {
				continue
			}
			if len(current.Owners) >= 256 {
				break
			}
			owner := SocketOwner{PID: pid, Name: strings.Join(f[3:], " ")}
			if n.boot != "" && counter(f[2]) != nil {
				owner.Version = processVersion(f[1], f[2], n.boot)
			}
			current.Owners = append(current.Owners, owner)
			continue
		case f[0] == "T" && ns != "":
			n.flowRows = append(n.flowRows, ns+" "+line)
			continue
		}
		n.Coverage[key] = Partial
	}
}

func procSocket(f []string) []string {
	raw, port, _ := strings.Cut(f[2], ":")
	if len(raw) != 8 && len(raw) != 32 || len(port) != 4 || f[3] != "1" && f[3] != "256" {
		return nil
	}
	b, err := hex.DecodeString(raw)
	if err != nil {
		return nil
	}
	if f[3] == "1" {
		for i := 0; i < len(b); i += 4 {
			slices.Reverse(b[i : i+4])
		}
	}
	ip, _ := netip.AddrFromSlice(b)
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil || p == 0 {
		return nil
	}
	family := "4"
	if ip.Is6() {
		family = "6"
	}
	return []string{"L", family, f[1], netip.AddrPortFrom(ip, uint16(p)).String(), "0", "0", "-"}
}

func endpointAddr(s string, v6 bool) (netip.AddrPort, string) {
	i := strings.LastIndexByte(s, ':')
	if i < 1 || !decimal(s[i+1:], 1, 65535) {
		return netip.AddrPort{}, ""
	}
	host, dev, _ := strings.Cut(strings.Trim(s[:i], "[]"), "%")
	host = strings.Trim(host, "[]")
	if dev != "" && !devicePattern.MatchString(dev) {
		return netip.AddrPort{}, ""
	}
	ip, err := netip.ParseAddr(host)
	if host == "*" {
		ip = netip.IPv4Unspecified()
		if v6 {
			ip = netip.IPv6Unspecified()
		}
	} else if err != nil {
		return netip.AddrPort{}, ""
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(number(s[i+1:]))), dev
}

func (n *networkData) listener(ns string, f []string) *NetworkEndpoint {
	if (f[1] != "4" && f[1] != "6") || (f[2] != "tcp" && f[2] != "udp") || counter(f[4]) == nil || counter(f[5]) == nil {
		return nil
	}
	ap, dev := endpointAddr(f[3], f[1] == "6")
	if !ap.IsValid() {
		return nil
	}
	k := socketKey{ns, f[2], dev, ap}
	if i, ok := n.sockets[k]; ok {
		e := &n.Endpoints[i]
		e.ReceiveQ += number(f[4])
		e.SendQ += number(f[5])
		return e
	}
	if len(n.Endpoints) >= 4096 {
		return nil
	}
	n.sockets[k] = len(n.Endpoints)
	wild6 := ap.Addr() == netip.IPv6Unspecified()
	n.Endpoints = append(n.Endpoints, NetworkEndpoint{
		Protocol: f[2], Address: ap.Addr().String(), Port: int(ap.Port()), Device: dev, Namespace: ns,
		Listening: true, Dual: wild6 && f[6] == "dual", uncertainDual: wild6 && f[6] != "only" && f[6] != "dual",
		ReceiveQ: number(f[4]), SendQ: number(f[5]), Owners: []SocketOwner{},
	})
	return &n.Endpoints[len(n.Endpoints)-1]
}

func (n *networkData) find(ns, proto string, addr netip.AddrPort, device string) *NetworkEndpoint {
	var anyIP = netip.IPv4Unspecified()
	if addr.Addr().Is6() {
		anyIP = netip.IPv6Unspecified()
	}
	if device == "" {
		for _, l := range n.links[ns] {
			if l.prefix.Addr() == addr.Addr() {
				device = l.dev
				break
			}
		}
	}
	for _, ip := range []netip.Addr{addr.Addr(), anyIP, netip.IPv6Unspecified()} {
		for _, dev := range []string{device, ""} {
			if i, ok := n.sockets[socketKey{ns, proto, dev, netip.AddrPortFrom(ip, addr.Port())}]; ok {
				e := &n.Endpoints[i]
				if ip.Is4() == addr.Addr().Is4() || e.Dual {
					return e
				}
			}
		}
	}
	return nil
}

func (n *networkData) flow(ns, line, key string) {
	f := strings.Fields(line)
	var local netip.AddrPort
	var peer netip.Addr
	var dev, proto string
	switch {
	case (len(f) == 5 || len(f) == 7) && f[0] == "T":
		proto = "tcp"
		local, dev = endpointAddr(f[1], false)
		remote, _ := endpointAddr(f[2], false)
		peer = remote.Addr()
	case len(f) == 6 && f[0] == "U" && decimal(f[2], 1, 65535):
		proto = "udp"
		ip, _ := netip.ParseAddr(f[1])
		local = netip.AddrPortFrom(ip.Unmap(), uint16(number(f[2])))
		peer, _ = netip.ParseAddr(f[3])
	default:
		n.Coverage[key] = Partial
		return
	}
	if !local.IsValid() || !peer.IsValid() {
		n.Coverage[key] = Partial
		return
	}
	// conntrack includes requests sent by this machine and routed flows.
	// An unrelated remote DNS server must not count towards a local *:53.
	if proto == "udp" && !local.Addr().IsLoopback() && !slices.ContainsFunc(n.links[ns], func(l netLink) bool { return l.prefix.Addr() == local.Addr() }) {
		if n.Coverage["addresses"] != Complete {
			n.Coverage["udp"] = Partial
		}
		return
	}
	e := n.find(ns, proto, local, dev)
	// ss sees local sockets. A listener can still accept connections that
	// bypass a source-specific DNAT rule on the same host port.
	if e == nil || !e.Listening && proto == "tcp" {
		return
	}
	if e.Traffic == nil {
		e.Traffic = &SocketTraffic{}
	}
	t := e.Traffic
	switch {
	case peer.IsLoopback() || slices.ContainsFunc(n.links[ns], func(l netLink) bool { return l.prefix.Addr() == peer }):
		t.Local++
	case n.internalSource(peer, ns):
		t.Internal++
	default:
		t.External++
	}
	addBytes := func(total **uint64, raw string) {
		if v := counter(raw); v != nil {
			if *total == nil {
				*total = v
			} else if *v <= ^uint64(0)-**total {
				**total += *v
			}
		}
	}
	if len(f) == 7 {
		addBytes(&t.Download, f[5])
		addBytes(&t.Upload, f[6])
		f = f[:5]
	}
	addBytes(&t.Received, f[len(f)-2])
	addBytes(&t.Sent, f[len(f)-1])
}
