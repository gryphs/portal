package transport

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
)

type socketKey struct{}

// SocketContext lets an upgraded terminal read counters from its own socket.
// Leave TLS, socket ownership, and admission accounting with the HTTP server.
func SocketContext(ctx context.Context, conn net.Conn) context.Context {
	if encrypted, ok := conn.(*tls.Conn); ok {
		conn = encrypted.NetConn()
	}
	if tracked, ok := conn.(*trackedConnection); ok {
		conn = tracked.Conn
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		return context.WithValue(ctx, socketKey{}, tcp)
	}
	return ctx
}

type TCPDelta struct {
	DataSegments, Retransmits uint32
}

// FrequentRetries is a queueing hint, not an estimate of packet loss. At
// least two retransmissions and one per 20 data segments in this interval.
func (d TCPDelta) FrequentRetries() bool {
	return d.Retransmits >= 2 && uint64(d.Retransmits)*20 >= uint64(d.DataSegments)
}

// TCPFeedback returns a single-reader sampler scoped to this attachment.
// A reverse proxy's loopback socket says nothing about the remote browser.
func (p Ingress) TCPFeedback(r *http.Request) func() (TCPDelta, bool) {
	tcp, _ := r.Context().Value(socketKey{}).(*net.TCPConn)
	if tcp == nil || p.AcceptProxy(r) {
		return nil
	}
	previous, ok := tcpCounters(tcp)
	if !ok {
		return nil
	}
	return func() (TCPDelta, bool) {
		current, ok := tcpCounters(tcp)
		if !ok {
			return TCPDelta{}, false
		}
		delta := TCPDelta{
			DataSegments: current.DataSegments - previous.DataSegments,
			Retransmits:  current.Retransmits - previous.Retransmits,
		}
		previous = current
		return delta, true
	}
}
