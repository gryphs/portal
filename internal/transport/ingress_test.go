package transport

import (
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestIngressBoundaries(t *testing.T) {
	p, err := ParseIngress("192.0.2.0/24, ::1/128,2001:db8::/32,192.0.2.0/24")
	if err != nil || !slices.Equal(p.Prefixes(), []string{"192.0.2.0/24", "::1/128", "2001:db8::/32"}) {
		t.Fatal(p, err)
	}
	for ip, allowed := range map[string]bool{
		"192.0.2.1:4821": true, "192.0.3.1:4821": false, "127.0.0.1:1": false,
		"[::ffff:192.0.2.1]:8": true, "[::ffff:192.0.3.1]:8": false,
		"[::1]:11888": true, "[2001:db8:31::5]:89": true, "[2001:db9::1]:59": false,
		"unknown": false, "localhost:80": false, "192.0.2.8": false,
	} {
		if p.Allows(ip) != allowed {
			t.Errorf("%s policy mismatch", ip)
		}
	}
	for _, raw := range []string{" ", "127.0.0.1", "127.0.0.1/8", "10.0.0.1/0", "::ffff:192.0.2.1/128", "::1/129", "10.0.0.0/8,", "0.0.0.0/0\nUser=root", strings.Repeat("10.0.0.0/8,", 64) + "::/0"} {
		if _, err := ParseIngress(raw); !errors.Is(err, ErrIngress) {
			t.Fatalf("invalid prefix accepted: %q", raw)
		}
	}
	unrestricted, err := ParseIngress("")
	if err != nil || len(unrestricted.Prefixes()) != 0 || !unrestricted.Allows("127.0.0.1:42518") {
		t.Fatal(err)
	}
}

func TestIngressFiltersBeforeTLS(t *testing.T) {
	raw, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	policy, _ := ParseIngress("127.0.0.2/32")
	listener := policy.Limiter().Filter(raw)
	defer listener.Close()
	result := make(chan string, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			result <- ""
			return
		}
		defer c.Close()
		result <- c.RemoteAddr().String()
	}()
	client, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := client.Read(make([]byte, 1)); err == nil || n != 0 {
		t.Fatal("untrusted peer received a response")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("deny left open socket")
	}
	dial := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}, Timeout: time.Second}
	trusted, err := dial.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer trusted.Close()
	select {
	case addr := <-result:
		if addr != trusted.LocalAddr().String() {
			t.Fatal("listener admitted wrong peer")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("trusted client could not connect")
	}
}

func TestIngressBoundsAndConcurrentClose(t *testing.T) {
	raw, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	limiter := Ingress{}.Limiter()
	listener := limiter.Filter(raw)
	defer listener.Close()
	limiter.stats.Limit = 2
	limiter.stats.PerPeer = 1
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	client := func(last byte, allowed bool) net.Conn {
		t.Helper()
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, last)}, Timeout: 2 * time.Second}
		c, err := d.Dial("tcp4", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		if !allowed {
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := c.Read(make([]byte, 1)); err == nil {
				t.Fatal("unexpected response")
			} else if errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("over-limit connection left open")
			}
			return nil
		}
		select {
		case incoming := <-accepted:
			if incoming.RemoteAddr().String() != c.LocalAddr().String() {
				t.Fatal("wrong connection admitted")
			}
			return incoming
		case <-time.After(2 * time.Second):
			t.Fatal("listener stalled")
			return nil
		}
	}
	one := client(1, true)
	client(1, false)
	two := client(2, true)
	client(3, false)
	if s := limiter.Stats(); s.Active != 2 || s.Busy != 2 || s.Denied != 0 {
		t.Fatal(s)
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { one.Close() })
	}
	wg.Wait()
	if s := limiter.Stats(); s.Active != 1 {
		t.Fatal("released socket more than once", s)
	}
	again := client(1, true)
	again.Close()
	two.Close()
	if s := limiter.Stats(); s.Active != 0 || s.Busy != 2 {
		t.Fatal(s)
	}
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	if len(limiter.byPeer) != 0 {
		t.Fatal("inactive peer addresses retained")
	}
}
