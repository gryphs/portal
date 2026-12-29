package transport

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"portal/internal/store"
	"portal/internal/vault"
)

func TestCertificate(t *testing.T) {
	key := vault.RandomKey()
	path := filepath.Join(t.TempDir(), "state", "db")
	if err := store.Init(path, key, nil); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	first, err := Ensure(db, []string{"192.0.2.2", "test.example", "2001:db8::1"}, false)
	if err != nil {
		t.Fatal(err)
	}
	next, err := Ensure(db, nil, false)
	if err != nil || first.Fingerprint != next.Fingerprint {
		t.Fatal("unexpected rotation", err)
	}
	m := NewManager(first)
	for _, s := range []string{"127.0.0.1:11888", "localhost:11888", "[::1]:11888", "[2001:db8::1]:11888", "192.0.2.2:11888", "TEST.example:11888"} {
		if !m.AcceptHost(s) {
			t.Error("wrongly rejected", s)
		}
	}
	for _, s := range []string{"127.0.0.1", "localhost:80", "evil.example:11888", "test.example.evil:11888", "[::]:11888"} {
		if m.AcceptHost(s) {
			t.Error("wrongly accepted", s)
		}
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(first.Public) {
		t.Fatal("bad cert")
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	srv.TLS = m.TLSConfig()
	// httptest creates a fallback certificate if no static certificate is
	// present. Set ours explicitly for this verified IP handshake.
	srv.TLS.Certificates = []tls.Certificate{first.pair}
	srv.StartTLS()
	defer srv.Close()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.TLS.Version != tls.VersionTLS13 || resp.StatusCode != 204 {
		t.Fatal("unexpected TLS result")
	}
	rotated, err := Ensure(db, nil, true)
	if err != nil || first.Fingerprint == rotated.Fingerprint {
		t.Fatal("rotation", err)
	}
	m.Replace(rotated)
	if m.AcceptHost("test.example:11888") {
		t.Fatal("old SAN retained")
	}
}

func TestNamePolicy(t *testing.T) {
	for _, name := range []string{"*.example.org", "0.0.0.0", "999.1.1.2", "name:443", "https://example.com", "foo,,bar", "bad name"} {
		if _, err := ParseNames(name); err == nil {
			t.Error("invalid name", name)
		}
	}
	if a, err := Address("::1"); err != nil || a != "[::1]:11888" {
		t.Fatal(a, err)
	}
}
