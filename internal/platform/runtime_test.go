package platform

import (
	"net"
	"testing"
	"time"
)

func TestListenHTTPSIncludesLoopback(t *testing.T) {
	for addr, want := range map[string]int{"127.0.0.1:0": 1, "127.0.0.2:0": 2, ":0": 1} {
		t.Run(addr, func(t *testing.T) {
			listeners, err := listenHTTPS(addr)
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range listeners {
				defer l.Close()
			}
			_, port, err := net.SplitHostPort(listeners[0].Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			conn, err := net.DialTimeout("tcp4", "127.0.0.1:"+port, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			if len(listeners) != want {
				t.Fatal("unexpected listener count", len(listeners))
			}
		})
	}
}
