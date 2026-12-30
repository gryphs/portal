package remote

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"portal/internal/sshtest"
)

func loopback(t testing.TB) Dialer {
	t.Helper()
	p, err := ParsePolicy("127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	return Dialer{Policy: p}
}

func TestPolicy(t *testing.T) {
	for _, raw := range []string{" ", "10.1.1.1/8", "127.0.0.1/0", "10.0.0.0/8\n", "::ffff:10.0.0.0/104"} {
		if _, err := ParsePolicy(raw); !errors.Is(err, ErrTarget) {
			t.Fatal("unexpected SSH network expansion", raw)
		}
	}
	p, err := ParsePolicy("192.0.2.0/24, 2001:db8::/32")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		addr    string
		allowed bool
	}{
		{"192.0.2.1", true}, {"::ffff:192.0.2.1", true}, {"2001:db8::2", true}, {"10.0.0.8", false},
		{"127.0.0.1", false}, {"::1", false}, {"169.254.169.254", false}, {"0.0.0.0", false}, {"fe80::1", false},
	} {
		if p.permits(netip.MustParseAddr(tc.addr)) != tc.allowed {
			t.Error(tc)
		}
	}
	open, _ := ParsePolicy("0.0.0.0/0")
	if open.permits(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("broad CIDR includes loopback")
	}
	if (Policy{}).permits(netip.MustParseAddr("::1")) {
		t.Fatal("loopback default")
	}
	for _, s := range []string{"", "host:22", "169.256.2.0", "127.1", "1.server\nwhoami", "-option", "bad/path", "::1%lo", "a..b", "user@host", "host && id"} {
		if _, err := (Endpoint{s, 22, "root"}).Normalize(); !errors.Is(err, ErrTarget) {
			t.Error(s, err)
		}
	}
	for _, s := range []string{"lab-gw", "web01.example.net", "2001:db8::1", "10.0.0.3"} {
		if _, err := (Endpoint{s, 22, "root"}).Normalize(); err != nil {
			t.Error(s, err)
		}
	}
}

func TestProbeAndPin(t *testing.T) {
	s := sshtest.New(t, nil)
	d := loopback(t)
	ep := Endpoint{Address: "127.0.0.1", Port: s.Port, User: "root"}
	ctx := t.Context()
	if _, err := (Dialer{}).probe(ctx, ep); !errors.Is(err, ErrForbidden) {
		t.Fatal(err)
	}
	info, err := d.probe(ctx, ep)
	if err != nil || info.Fingerprint != s.Fingerprint || info.Type != "ssh-ed25519" {
		t.Fatal(err, info)
	}
	password := Credential{Mode: "password", Password: sshtest.Password}
	if _, err := d.dial(ctx, ep, "SHA256:"+strings.Repeat("x", 43), password); !errors.Is(err, ErrKey) {
		t.Fatal(err)
	}
	if count := s.AuthRequests.Load(); count != 0 {
		t.Fatal("credentials sent before key verification", count)
	}
	var public string
	for _, cred := range []Credential{password, {Mode: "key", PrivateKey: s.PrivateKey}, {Mode: "key", PrivateKey: s.EncryptedKey, Passphrase: sshtest.Password}} {
		conn, err := d.dial(ctx, ep, s.Fingerprint, cred)
		if err != nil {
			t.Fatal(err)
		}
		if cred.Mode == "key" {
			if conn.LoginKey == nil || conn.LoginKey.Type != "ssh-ed25519" || !fingerprintPattern.MatchString(conn.LoginKey.Fingerprint) || conn.LoginKey.Fingerprint == s.Fingerprint {
				t.Fatal("missing or wrong login key")
			}
			if public != "" && conn.LoginKey.Fingerprint != public {
				t.Fatal("different identity for encrypted encoding")
			}
			public = conn.LoginKey.Fingerprint
		} else if conn.LoginKey != nil {
			t.Fatal("password returned key metadata")
		}
		conn.Close()
	}
	password.Password = "bad"
	if _, err := d.dial(ctx, ep, s.Fingerprint, password); !errors.Is(err, ErrAuth) {
		t.Fatal(err)
	}
	if _, err := d.dial(ctx, ep, s.Fingerprint, Credential{Mode: "key", PrivateKey: s.EncryptedKey}); !errors.Is(err, ErrCredential) {
		t.Fatal(err)
	}
}

func TestTimeoutAndCancellation(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	d := loopback(t)
	d.Timeout = 100 * time.Millisecond
	ep := Endpoint{"127.0.0.1", l.Addr().(*net.TCPAddr).Port, "root"}
	client := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); client <- c }()
	start := time.Now()
	if _, err := d.probe(t.Context(), ep); !errors.Is(err, ErrTimeout) {
		t.Fatal(err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("timeout ignored")
	}
	(<-client).Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := d.probe(ctx, ep); err == nil {
		t.Fatal("cancellation ignored")
	}
}
