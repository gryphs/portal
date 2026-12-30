package transport

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

var (
	ErrIngress     = errors.New("invalid web client network")
	ErrProxyDomain = errors.New("invalid reverse proxy domain")
	loopback       = netip.MustParseAddr("127.0.0.1")
)

// Ingress describes trusted TCP peers. Neither HTTP headers nor the Host/SAN
// are evidence of the client address. The direct and local proxy paths
// have separate policies, but share one connection budget.
type Ingress struct {
	networks     []netip.Prefix
	proxyDomains []string
}

func ParseIngress(spec string) (Ingress, error) {
	var policy Ingress
	if spec == "" {
		return policy, nil
	}
	if len(spec) > 4096 || strings.ContainsAny(spec, "\r\n\x00") || strings.Count(spec, ",") >= 64 {
		return Ingress{}, ErrIngress
	}
	for _, part := range strings.Split(spec, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(part))
		// Refuse to silently widen a mistyped host address to a whole subnet.
		if err != nil || prefix.Addr().Is4In6() || prefix.Masked() != prefix {
			return Ingress{}, ErrIngress
		}
		if !slices.Contains(policy.networks, prefix) {
			policy.networks = append(policy.networks, prefix)
		}
	}
	return policy, nil
}

func (p Ingress) Prefixes() []string {
	out := make([]string, len(p.networks))
	for i, net := range p.networks {
		out[i] = net.String()
	}
	return out
}

// Proxy domains identify the browser's HTTPS origin, not names on our
// upstream certificate. Only emit validated DNS names in a systemd unit.
func (p Ingress) WithProxyDomains(raw string) (Ingress, error) {
	if len(raw) > 4096 || strings.ContainsAny(raw, "\r\n\x00") {
		return Ingress{}, ErrProxyDomain
	}
	names, err := ParseNames(raw)
	if err != nil || raw != "" && len(names) == 0 {
		return Ingress{}, ErrProxyDomain
	}
	for _, name := range names {
		if _, err := netip.ParseAddr(name); err == nil || !strings.Contains(name, ".") {
			return Ingress{}, ErrProxyDomain
		}
	}
	p.proxyDomains = names
	return p, nil
}

func (p Ingress) ProxyDomains() []string { return slices.Clone(p.proxyDomains) }

func (p Ingress) localProxy(peer netip.Addr, local net.Addr) bool {
	addr, ok := local.(*net.TCPAddr)
	return len(p.proxyDomains) > 0 && peer == loopback && ok && addr.AddrPort().Addr().Unmap() == loopback
}

func (p Ingress) AcceptProxy(r *http.Request) bool {
	if len(p.proxyDomains) == 0 {
		return false
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if err != nil || !p.localProxy(peer.Addr().Unmap(), local) {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(r.Host, ":443"))
	return slices.Contains(p.proxyDomains, host)
}

func (p Ingress) Allows(raw string) bool {
	if len(p.networks) == 0 {
		return true
	}
	peer, err := netip.ParseAddrPort(raw)
	if err != nil {
		return false
	}
	return p.contains(peer.Addr())
}

func (p Ingress) contains(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	for _, prefix := range p.networks {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func (p Ingress) Limiter() *IngressLimiter {
	return &IngressLimiter{
		ingress: p, byPeer: make(map[netip.Addr]int),
		stats: IngressStats{Limit: 512, PerPeer: 128},
	}
}

// IngressStats counts TCP sockets, including handshakes and upgraded WSS.
// Aggregate counters never expose other clients' IP addresses.
type IngressStats struct {
	Active  int    `json:"active"`
	Limit   int    `json:"limit"`
	PerPeer int    `json:"perPeer"`
	Denied  uint64 `json:"denied"`
	Busy    uint64 `json:"busy"`
}

type IngressLimiter struct {
	ingress Ingress
	mu      sync.Mutex
	byPeer  map[netip.Addr]int
	stats   IngressStats
}

func (l *IngressLimiter) Stats() IngressStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stats
}

func (l *IngressLimiter) admit(peer netip.Addr, local net.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	// A local proxy may reach TLS even when the direct client CIDRs exclude
	// loopback. The HTTP handler must then match the configured Host.
	if !peer.IsValid() || (len(l.ingress.networks) != 0 && !l.ingress.contains(peer) && !l.ingress.localProxy(peer, local)) {
		l.stats.Denied++
		return false
	}
	if l.stats.Active >= l.stats.Limit || l.byPeer[peer] >= l.stats.PerPeer {
		l.stats.Busy++
		return false
	}
	l.byPeer[peer]++
	l.stats.Active++
	return true
}

func (l *IngressLimiter) release(peer netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stats.Active--
	if l.byPeer[peer] == 1 {
		delete(l.byPeer, peer)
	} else {
		l.byPeer[peer]--
	}
}

type trackedConnection struct {
	net.Conn
	release func()
}

func (c *trackedConnection) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

// Filter TCP before the HTTP server allocates TLS state.
func (l *IngressLimiter) Filter(listener net.Listener) net.Listener {
	return &ingressListener{listener, l}
}

type ingressListener struct {
	net.Listener
	*IngressLimiter
}

func (l *ingressListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		var peer netip.Addr
		if tcp, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			peer = tcp.AddrPort().Addr().Unmap().WithZone("")
		}
		if l.admit(peer, conn.LocalAddr()) {
			return &trackedConnection{conn, sync.OnceFunc(func() { l.release(peer) })}, nil
		}
		conn.Close()
	}
}
