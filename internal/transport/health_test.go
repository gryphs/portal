package transport

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestEntryHealth(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	for _, mode := range []string{"ok", "http1", "wrong-cert", "expired", "redirect", "oversized", "wrong-type", "wrong-title", "not-denied", "wrong-error", "obsolete-tls", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			if mode == "expired" {
				now = now.Add(-400 * 24 * time.Hour)
			}
			rec, err := issue(now, nil)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := load(rec)
			if err != nil {
				t.Fatal(err)
			}
			var requests atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Method != "GET" {
					t.Error("credentialed or unsafe request")
				}
				if r.URL.Path == "/" {
					if mode == "redirect" {
						http.Redirect(w, r, "/other", 302)
						return
					}
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					if mode == "wrong-type" {
						w.Header().Set("Content-Type", "application/json")
					}
					if mode == "oversized" {
						w.Write([]byte(strings.Repeat("x", 65537)))
					}
					if mode != "wrong-title" {
						w.Write([]byte(`<title>Portal</title><div id="root"></div>`))
					}
					return
				}
				if r.URL.Path != "/api/session" {
					t.Error("unexpected path")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if mode != "not-denied" {
					w.WriteHeader(401)
				}
				if mode == "wrong-error" {
					w.Write([]byte(`{}`))
					return
				}
				w.Write([]byte(`{"code":"expired"}`))
			}))
			server.TLS = &tls.Config{Certificates: []tls.Certificate{cert.pair}}
			if mode == "obsolete-tls" {
				server.TLS.MaxVersion = tls.VersionTLS12
			}
			server.EnableHTTP2 = mode != "http1"
			server.StartTLS()
			defer server.Close()
			if mode == "wrong-cert" {
				other, _ := issue(now, nil)
				cert, err = Describe(other.Cert)
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "cancel" {
				cancel()
			}
			addr := netip.MustParseAddrPort(server.Listener.Addr().String())
			h, err := cert.checkEndpoint(ctx, addr.Addr(), strings.TrimPrefix(server.Listener.Addr().String(), "127.0.0.1:"))
			switch mode {
			case "ok", "http1":
				expected := "HTTP/2.0"
				if mode == "http1" {
					expected = "HTTP/1.1"
				}
				if err != nil || h.URL != server.URL || h.TLS != "TLS 1.3" || h.HTTP != expected || h.Fingerprint != cert.Fingerprint || requests.Load() != 2 {
					t.Fatal(h, err)
				}
			default:
				if err == nil {
					t.Fatal("unhealthy endpoint accepted")
				}
				if mode == "redirect" && requests.Load() != 1 {
					t.Error("redirect followed")
				}
			}
		})
	}
}

func TestHealthAddress(t *testing.T) {
	for _, addr := range []string{"::1", "127.0.0.1", "::ffff:10.50.0.5", "2001:db8::1"} {
		if _, err := HealthIP(addr); err != nil {
			t.Error(err)
		}
	}
	for _, addr := range []string{"::", "localhost", "[::1]", "::1%1", "127.0.0.1:11888", "0.0.0.0", "ff02::1"} {
		if _, err := HealthIP(addr); err == nil {
			t.Error("accepted", addr)
		}
	}
	rec, _ := issue(time.Now(), nil)
	cert, _ := Describe(rec.Cert)
	if _, err := cert.Check(t.Context(), "192.0.2.254"); err == nil || !strings.Contains(err.Error(), "未覆盖") {
		t.Error(err)
	}
}
