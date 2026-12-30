package remote

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// Let the kernel detect idle peer loss and bound unacknowledged sends,
// including a zero-window peer. No extra SSH requests or shared per-request
// socket deadlines. Older kernels and restrictive sandboxes may decline
// these optimizations; operation deadlines still apply.
func tuneToolSocket(socket net.Conn) {
	tcp, ok := socket.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tcp.SetKeepAliveConfig(net.KeepAliveConfig{
		Enable: true, Idle: 20 * time.Second, Interval: 10 * time.Second, Count: 3,
	})
	raw, err := tcp.SyscallConn()
	if err == nil {
		_ = raw.Control(func(fd uintptr) {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, 30_000)
		})
	}
}
