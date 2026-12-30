//go:build !linux

package transport

import "net"

func tcpCounters(*net.TCPConn) (TCPDelta, bool) { return TCPDelta{}, false }
