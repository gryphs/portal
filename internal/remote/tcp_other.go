//go:build !linux

package remote

import "net"

func tuneToolSocket(net.Conn) {}
