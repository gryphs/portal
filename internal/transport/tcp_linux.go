package transport

import (
	"net"

	"golang.org/x/sys/unix"
)

func tcpCounters(tcp *net.TCPConn) (TCPDelta, bool) {
	raw, err := tcp.SyscallConn()
	if err != nil {
		return TCPDelta{}, false
	}
	var info *unix.TCPInfo
	var readErr error
	err = raw.Control(func(fd uintptr) {
		info, readErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	})
	if err != nil || readErr != nil || info == nil || info.Data_segs_out == 0 {
		return TCPDelta{}, false
	}
	return TCPDelta{DataSegments: info.Data_segs_out, Retransmits: info.Total_retrans}, true
}
