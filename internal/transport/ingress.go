package transport

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

var ErrIngress = errors.New("invalid web client network")

// Ingress describes trusted TCP peers. Neither HTTP headers nor the Host/SAN
// are evidence of the client address. Empty means no application filter.
type Ingress struct{ networks []netip.Prefix }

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

// Filter TCP before the HTTP server allocates TLS state or exposes the
// certificate. Closing the underlying listener unblocks Accept on shutdown.
func (p Ingress) Filter(listener net.Listener) *IngressListener {
	return &IngressListener{
		Listener: listener, ingress: p, byPeer: make(map[netip.Addr]int),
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

type IngressListener struct {
	net.Listener
	ingress Ingress
	mu      sync.Mutex
	byPeer  map[netip.Addr]int
	stats   IngressStats
}

func (l *IngressListener) Stats() IngressStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stats
}

func (l *IngressListener) admit(peer netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !peer.IsValid() || (len(l.ingress.networks) != 0 && !l.ingress.contains(peer)) {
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

func (l *IngressListener) release(peer netip.Addr) {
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

func (l *IngressListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		var peer netip.Addr
		if tcp, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			peer = tcp.AddrPort().Addr().Unmap().WithZone("")
		}
		if l.admit(peer) {
			return &trackedConnection{conn, sync.OnceFunc(func() { l.release(peer) })}, nil
		}
		conn.Close()
	}
}
