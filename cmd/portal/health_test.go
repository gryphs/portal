package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"portal/internal/transport"
)

func TestHealthOptions(t *testing.T) {
	c, _ := testCLI(t, "")
	for _, flags := range [][]string{{"--ip=site.test"}, {"--cert-file=a", "--system"}, {"--data-dir=x", "--cert-file=a"}, {"--cert-file="}, {"--key-file=private"}} {
		if _, err := c.parse(append([]string{"health"}, flags...)); err == nil {
			t.Error(flags)
		}
	}
	cfg, err := c.parse([]string{"health", "--cert-file=portal.crt", "--ip=::1", "--json"})
	if err != nil || !cfg.asJSON || cfg.ip != "::1" || cfg.certFile != "portal.crt" {
		t.Fatal(cfg, err)
	}
}

func TestPublicProbeCertificate(t *testing.T) {
	s := httptest.NewTLSServer(nil)
	defer s.Close()
	cert, err := transport.Describe(s.Certificate().Raw)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	name := filepath.Join(dir, "public.crt")
	for i, v := range []string{string(cert.Public), "", string(cert.Public) + string(cert.Public), "non-certificate\n" + string(cert.Public), string(cert.Public) + "\nsecret", "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n"} {
		if err := os.WriteFile(name, []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := readCertificate(name)
		if i == 0 && (err != nil || cert.Fingerprint != got.Fingerprint) {
			t.Fatal(err)
		}
		if i != 0 && err == nil {
			t.Fatal(i)
		}
	}
	if _, err := readCertificate(dir); err == nil {
		t.Error("directory accepted")
	}
}
