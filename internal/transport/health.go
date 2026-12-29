package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// Health describes an end-to-end, unauthenticated check of the public entry.
type Health struct {
	URL         string    `json:"url"`
	TLS         string    `json:"tls"`
	HTTP        string    `json:"http"`
	Fingerprint string    `json:"fingerprint"`
	Expires     time.Time `json:"expires"`
	ElapsedMS   int64     `json:"elapsedMs"`
}

func HealthIP(raw string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Zone() != "" || !(ip.Unmap().IsGlobalUnicast() || ip.Unmap().IsLoopback()) {
		return netip.Addr{}, errors.New("请用 --ip 指定 Portal 的 IPv4 或 IPv6 地址，不含协议和端口")
	}
	return ip.Unmap(), nil
}

func (c Certificate) Check(ctx context.Context, address string) (Health, error) {
	ip, err := HealthIP(address)
	if err != nil {
		return Health{}, err
	}
	return c.checkEndpoint(ctx, ip, Port)
}

func (c Certificate) checkEndpoint(ctx context.Context, ip netip.Addr, port string) (Health, error) {
	start := time.Now()
	leaf := c.pair.Leaf
	if leaf == nil || leaf.VerifyHostname(ip.String()) != nil {
		return Health{}, errors.New("公钥证书未覆盖此 IP，请用 portal cert 核对覆盖地址")
	}
	// Use only the out-of-band public certificate. Retain normal chain, time
	// and SAN validation, and require the exact leaf even if given a CA.
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	client := http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13, VerifyConnection: func(s tls.ConnectionState) error {
				if len(s.PeerCertificates) == 0 || !s.PeerCertificates[0].Equal(leaf) {
					return errors.New("入口返回的证书与本地证书不同")
				}
				return nil
			}},
			ForceAttemptHTTP2: true, MaxResponseHeaderBytes: 32 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	h := Health{URL: "https://" + net.JoinHostPort(ip.String(), port), Fingerprint: c.Fingerprint, Expires: c.Expires}
	get := func(path, contentType string, status int) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.URL+path, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("连接失败，请核对服务、证书、监听地址和入口网段 (%w)", err)
		}
		defer resp.Body.Close()
		kind, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if resp.StatusCode != status || kind != contentType {
			return nil, fmt.Errorf("%s 返回非预期响应 (HTTP %d)", path, resp.StatusCode)
		}
		h.TLS = tls.VersionName(resp.TLS.Version)
		h.HTTP = resp.Proto
		const limit = 64 << 10
		b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil || len(b) > limit {
			return nil, fmt.Errorf("无法读取 %s 的完整响应", path)
		}
		return b, nil
	}
	html, err := get("/", "text/html", http.StatusOK)
	if err != nil {
		return Health{}, err
	}
	if !bytes.Contains(html, []byte(`id="root"`)) || !bytes.Contains(html, []byte("<title>Portal")) {
		return Health{}, errors.New("无法识别 Portal 首页")
	}
	body, err := get("/api/session", "application/json", http.StatusUnauthorized)
	if err != nil {
		return Health{}, err
	}
	var result struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(body, &result) != nil || result.Code != "expired" {
		return Health{}, errors.New("会话接口未正确拒绝匿名请求")
	}
	h.ElapsedMS = time.Since(start).Milliseconds()
	return h, nil
}
