package transport

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTerminalTCPFeedback(t *testing.T) {
	if (TCPDelta{8, 1}).FrequentRetries() || (TCPDelta{1000, 3}).FrequentRetries() || !(TCPDelta{40, 2}).FrequentRetries() {
		t.Fatal("unexpected response to TCP retries")
	}
	policy, err := (Ingress{}).WithProxyDomains("portal.example")
	if err != nil {
		t.Fatal(err)
	}
	server, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := net.Dial("tcp", server.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	sock, err := policy.Limiter().Filter(server).Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	if _, err := sock.Write([]byte("sample")); err != nil {
		t.Fatal(err)
	}
	ctx := SocketContext(t.Context(), tls.Server(sock, &tls.Config{}))
	ctx = context.WithValue(ctx, http.LocalAddrContextKey, sock.LocalAddr())
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://portal.example/", nil)
	req.RemoteAddr = sock.RemoteAddr().String()
	if !policy.AcceptProxy(req) || policy.TCPFeedback(req) != nil {
		t.Fatal("loopback proxy reported as browser TCP")
	}
	req.Host = "127.0.0.1:11888"
	get := policy.TCPFeedback(req)
	if get == nil {
		t.Skip("TCP_INFO unavailable on this kernel")
	}
	if _, ok := get(); !ok {
		t.Fatal("missing TCP counters")
	}
	sock.Close()
	if _, ok := get(); ok {
		t.Fatal("sampled a closed socket")
	}
}
