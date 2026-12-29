package transport

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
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
func (p Ingress) Filter(listener net.Listener) net.Listener {
	if len(p.networks) == 0 {
		return listener
	}
	return ingressListener{listener, p}
}

type ingressListener struct {
	net.Listener
	ingress Ingress
}

func (l ingressListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if tcp, ok := conn.RemoteAddr().(*net.TCPAddr); ok && l.ingress.contains(tcp.AddrPort().Addr()) {
			return conn, nil
		}
		conn.Close()
	}
}
