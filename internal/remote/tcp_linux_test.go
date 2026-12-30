package remote

import (
	"context"
	"net"
	"testing"

	"golang.org/x/sys/unix"

	"portal/internal/linux"
)

func TestToolSocketOptions(t *testing.T) {
	p, _, _ := testPool(t, nil)
	err := p.Tools(t.Context(), "linux", 1, linux.Change{}, func(_ context.Context, c *Tools) error {
		raw, err := c.link.conn.Socket.(*net.TCPConn).SyscallConn()
		if err != nil {
			return err
		}
		return raw.Control(func(fd uintptr) {
			for opt, want := range map[int]int{
				unix.TCP_NODELAY: 1, unix.TCP_KEEPIDLE: 20, unix.TCP_KEEPINTVL: 10, unix.TCP_KEEPCNT: 3, unix.TCP_USER_TIMEOUT: 30_000,
			} {
				got, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, opt)
				if err != nil {
					t.Log("kernel option unavailable", opt)
					continue
				}
				if got != want {
					t.Errorf("socket option %d = %d, want %d", opt, got, want)
				}
			}
		})
	})
	if err != nil {
		t.Fatal(err)
	}
}
