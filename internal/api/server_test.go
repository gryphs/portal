package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"portal/internal/identity"
	"portal/internal/inventory"
	"portal/internal/provenance"
	"portal/internal/remote"
	"portal/internal/sshtest"
	"portal/internal/store"
	"portal/internal/transport"
	"portal/internal/vault"
)

const (
	testURL       = "https://127.0.0.1:11888"
	loginPassword = "correct horse for account testing"
)

type testClient struct {
	t        *testing.T
	server   *Server
	http     *http.Client
	cookie   *http.Cookie
	identity string
	csrf     string
	origin   string
	host     string
	rev      string
}

func fixture(t *testing.T) *testClient {
	return fixtureWithIngress(t, transport.Ingress{})
}

func fixtureWithIngress(t *testing.T, ingress transport.Ingress) *testClient {
	t.Helper()
	p := filepath.Join(t.TempDir(), "state", "portal.db")
	k := vault.RandomKey()
	seed, err := identity.Owner("admin", loginPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Init(p, k, seed); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(p, k)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	cert, err := transport.Ensure(db, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	manager := transport.NewManager(cert)
	policy, _ := remote.ParsePolicy("127.0.0.1/32")
	api, err := New(t.Context(), Config{DB: db, TLS: manager, SSH: policy, Version: "test", Ingress: ingress})
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the real protocol with a small cost and no wall-clock wait.
	// Packaged browser tests use the full production profile.
	api.loginPoW.cost = testLoginCost()
	t.Cleanup(api.Close)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: api, ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(tls.NewListener(ingress.Limiter().Filter(l), manager.TLSConfig()))
	t.Cleanup(func() { srv.Close() })
	trusted := x509.NewCertPool()
	if !trusted.AppendCertsFromPEM(cert.Public) {
		t.Fatal("certificate")
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trusted}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", l.Addr().String())
	}}
	t.Cleanup(tr.CloseIdleConnections)
	return &testClient{t: t, server: api, http: &http.Client{Transport: tr}, origin: testURL, rev: "1"}
}

func (c *testClient) call(method, path string, data any, status int) []byte {
	c.t.Helper()
	return c.callWithApproval(method, path, data, status, "")
}

func (c *testClient) callWithApproval(method, path string, data any, status int, approval string) []byte {
	c.t.Helper()
	var body io.Reader
	if data != nil {
		b, err := json.Marshal(data)
		if err != nil {
			c.t.Fatal(err)
		}
		body = bytes.NewReader(b)
	}
	ctx, cancel := context.WithTimeout(c.t.Context(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, testURL+"/api/"+path, body)
	if err != nil {
		c.t.Fatal(err)
	}
	if c.origin != "" {
		req.Header.Set("Origin", c.origin)
	}
	if c.host != "" {
		req.Host = c.host
	}
	req.Header.Set("X-Portal-CSRF", c.csrf)
	req.Header.Set("X-Portal-Session", c.identity)
	req.Header.Set("X-Portal-Revision", c.rev)
	if approval != "" {
		req.Header.Set("X-Portal-Confirmation", approval)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", "192.0.2.99")
	if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	res, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	if res.StatusCode != status {
		c.t.Fatalf("%s %s got %d expected %d: %s", method, path, res.StatusCode, status, b)
	}
	if res.TLS == nil || res.TLS.Version != tls.VersionTLS13 || res.Header.Get("Cache-Control") != "no-store" || !strings.Contains(res.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		c.t.Fatal("security headers")
	}
	for _, cookie := range res.Cookies() {
		if cookie.Name == cookieName {
			c.cookie = cookie
		}
	}
	return b
}

func (c *testClient) login(name, pass string) identity.Session {
	c.t.Helper()
	b := c.call("POST", "login", c.loginBody(name, pass, ""), 200)
	var a identity.Session
	if err := json.Unmarshal(b, &a); err != nil {
		c.t.Fatal(err)
	}
	if a.CSRF == "" || a.IP != "127.0.0.1" || !c.cookie.HttpOnly || !c.cookie.Secure || c.cookie.SameSite != http.SameSiteStrictMode || c.cookie.Domain != "" || c.cookie.Path != "/" {
		c.t.Fatal("cookie or origin IP")
	}
	c.csrf = a.CSRF
	return a
}

func TestAuthBoundary(t *testing.T) {
	c := fixture(t)
	r := httptest.NewRequest("GET", "http://127.0.0.1:11888/api/session", nil)
	w := httptest.NewRecorder()
	c.server.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("http accepted")
	}
	c.call("GET", "session", nil, 401)
	c.origin = ""
	c.call("POST", "login", nil, 403)
	c.origin = "https://bad.example"
	c.call("POST", "login", nil, 403)
	c.origin = testURL
	c.call("POST", "login", c.loginBody("admin", "bad", ""), 401)
	c.call("POST", "login", map[string]any{"name": "admin", "password": loginPassword, "role": "admin"}, 400)
	s := c.login("admin", loginPassword)
	c.identity = "stale-tab"
	c.call("GET", "hosts", nil, 401)
	c.call("POST", "session/touch", nil, 401)
	c.identity = s.ID
	c.csrf = ""
	c.call("POST", "session/touch", nil, 403)
	c.csrf = s.CSRF
	c.call("POST", "session/touch", nil, 200)
	c.call("POST", "session/verify", map[string]string{"password": loginPassword}, 200)
	c.call("GET", "sessions", nil, 200)
	c.call("GET", "members", nil, 200)
	c.call("GET", "system", nil, 200)
	c.call("GET", "system/README.txt", nil, 404)
	if provenance.Available() {
		for alias, name := range map[string]string{"sbom": provenance.SBOM, "notices": provenance.Notices} {
			want, err := provenance.Read(name)
			if err != nil || !bytes.Equal(c.call("GET", "system/"+alias, nil, 200), want) {
				t.Fatal("release metadata mismatch", name)
			}
		}
	}
	c.call("GET", "audit?before=bad", nil, 400)
	c.call("POST", "audit/verify", nil, 200)
	c.call("POST", "logout", nil, 204)
	c.call("GET", "session", nil, 401)
}

func fixtureCommand(cmd string, in io.Reader, out, stderr io.Writer) uint32 {
	if _, err := io.Copy(io.Discard, in); err != nil {
		return 1
	}
	switch {
	case strings.Contains(cmd, "portal:posture"):
		io.WriteString(out, sshtest.Posture(time.Now(), sshtest.Correlated))
	case strings.Contains(cmd, "portal:metrics"):
		io.WriteString(out, strings.Join([]string{
			"cpu 1 1 1 10", "100 80", "MemTotal: 1024 kB\nMemAvailable: 512 kB", "1 2 3 2/80 142", "node\n6.8\nx86_64", "PRETTY_NAME=Portal", "2\nmodel name : CPU", "/dev/vda 100 30 70 30% /", "boot", "cpu 2 2 1 18",
		}, "\x00"))
	case strings.Contains(cmd, "portal:services"):
		io.WriteString(out, "nginx.service loaded active running Web server\n\x00nginx.service enabled enabled\n")
	case strings.Contains(cmd, "portal:service-details"):
		io.WriteString(out, "Id=nginx.service\nNames=nginx.service\nLoadState=loaded\nActiveState=active\nMainPID=38\n")
	case strings.Contains(cmd, "portal:service-change"):
	case strings.Contains(cmd, "portal:system-log"):
		io.WriteString(out, "log line\n")
	case strings.Contains(cmd, "portal:network"):
		io.WriteString(out, sshtest.Network())
	case strings.Contains(cmd, "portal:firewall"):
		io.WriteString(out, "22\x00ufw\x00Status: active\n443/tcp ALLOW IN Anywhere\n")
	case strings.Contains(cmd, "portal:disk"):
		io.WriteString(out, "2048\t./var\x004096\t.\x00\x00portal-status=0\x00")
	default:
		return 127
	}
	return 0
}

func (c *testClient) addHost(node *sshtest.Server) inventory.Host {
	c.t.Helper()
	return c.addNamedHost("web-01", node)
}

func (c *testClient) addNamedHost(name string, node *sshtest.Server) inventory.Host {
	c.t.Helper()
	input := inventory.Input{
		Details:     inventory.Details{Name: name},
		Endpoint:    remote.Endpoint{Address: "127.0.0.1", Port: node.Port, User: "root"},
		Fingerprint: node.Fingerprint,
		Credential:  &remote.Credential{Mode: "password", Password: sshtest.Password},
	}
	c.call("POST", "hosts/probe", input.Endpoint, 200)
	b := c.call("POST", "hosts", input, 200)
	if bytes.Contains(b, []byte(sshtest.Password)) {
		c.t.Fatal("credential leaked")
	}
	var h inventory.Host
	if err := json.Unmarshal(b, &h); err != nil {
		c.t.Fatal(err)
	}
	c.call("POST", "hosts/"+h.ID+"/refresh", nil, 200)
	// The initial automatic probe has its own channel. Wait for both
	// observations before asserting exact SSH dispatch counts in tests.
	waitFor(c.t, func() bool {
		state, err := c.server.sampler.Security(h.ID, h.Revision)
		return err == nil && !state.Checking && len(state.History) > 0
	})
	return h
}

func TestHostRouting(t *testing.T) {
	node := sshtest.New(t, fixtureCommand)
	c := fixture(t)
	c.login("admin", loginPassword)
	h := c.addHost(node)
	base := "hosts/" + h.ID
	for _, p := range []string{"hosts", "metrics", "metrics?range=24h", "metrics?range=7d", base, base + "/metrics?range=24h", base + "/services", base + "/logs?source=system&limit=10&priority=7", base + "/firewall", base + "/network", base + "/files?path=/"} {
		data := c.call("GET", p, nil, 200)
		if bytes.Contains(data, []byte(sshtest.Password)) {
			t.Fatal("credential in API")
		}
	}
	for _, bad := range []string{"metrics?range=all", "metrics?range=7d&range=24h", "metrics?group=prod&group=dev"} {
		c.call("GET", bad, nil, 400)
	}
	if data := c.call("GET", "metrics?range=24h&group=other", nil, 200); !bytes.Equal(bytes.TrimSpace(data), []byte("[]")) {
		t.Fatal("unexpected per-group metrics")
	}
	c.call("POST", base+"/disk", map[string]any{"path": "/", "kind": "usage"}, 200)
	c.call("POST", base+"/services", map[string]any{"name": "ssh.service", "action": "stop"}, 403)
	const details = "/services/detail?name=nginx.service"
	if info := c.call("GET", base+details, nil, 200); !bytes.Contains(info, []byte(`"mainPid":38`)) {
		t.Fatal("missing service fields")
	}
	c.call("GET", base+details+"&name=ssh.service", nil, 400)
	c.call("GET", base+"/services/detail?name=invalid", nil, 400)
	restart := map[string]any{"name": "nginx.service", "action": "restart"}
	c.rev = "2"
	c.call("GET", base+"/metrics?range=7d", nil, 409)
	c.call("GET", base+details, nil, 409)
	c.call("GET", base+"/processes", nil, 409)
	c.call("POST", base+"/services", restart, 409)
	c.rev = "1"
	c.write(base+"/services", restart, 204)
	c.write(base+"/files", map[string]any{"action": "create", "path": "/tmpfile", "content": "no audit file body"}, 204)
	c.call("GET", base+"/files/download?path=/tmpfile&version=stale", nil, 409)
	c.call("GET", base+"/files/text?path=/tmpfile&version=stale", nil, 409)
	if b := c.call("GET", base+"/files/download?path=/tmpfile", nil, 200); string(b) != "no audit file body" {
		t.Fatal("download failed")
	}
	if b := c.call("GET", "audit", nil, 200); bytes.Contains(b, []byte("no audit file body")) {
		t.Fatal("file body in audit")
	}
	c.call("DELETE", base, map[string]int{"revision": 1}, 204)
	c.call("GET", base, nil, 404)
}

func TestViewerCannotOperate(t *testing.T) {
	node := sshtest.New(t, fixtureCommand)
	admin := fixture(t)
	admin.login("admin", loginPassword)
	h := admin.addHost(node)
	admin.call("POST", "members", map[string]any{"name": "view", "role": "viewer", "password": loginPassword, "hosts": []string{h.ID}}, 200)
	c := *admin
	c.cookie = nil
	c.login("view", loginPassword)
	c.call("GET", "hosts", nil, 403)
	c.call("PUT", "password", map[string]string{"oldPassword": loginPassword, "newPassword": loginPassword + "!"}, 204)
	c.login("view", loginPassword+"!")
	base := "hosts/" + h.ID
	if data := c.call("GET", "hosts", nil, 200); bytes.Contains(data, []byte(`"security":`)) {
		t.Fatal("viewer received security summary")
	}
	c.call("GET", base, nil, 200)
	for _, p := range []string{"members", "system", "audit", "hosts/unknown", "hosts/unknown/metrics?range=7d", base + "/files?path=/", base + "/network", base + "/security", base + "/security/probe", base + "/services", base + "/services/detail?name=nginx.service", base + "/processes/detail?pid=1", base + "/logs", base + "/terminal"} {
		c.call("GET", p, nil, 403)
	}
	for _, p := range []string{"hosts", "hosts/probe", base + "/firewall", base + "/security/probe", base + "/terminal/ticket"} {
		c.call("POST", p, nil, 403)
	}
}

func (c *testClient) ws(ctx context.Context, base, token, origin string, status int) *websocket.Conn {
	c.t.Helper()
	h := http.Header{}
	h.Set("Origin", origin)
	h.Set("Cookie", c.cookie.Name+"="+c.cookie.Value)
	ws, res, err := websocket.Dial(ctx, "wss://127.0.0.1:11888/api/"+base+"/terminal", &websocket.DialOptions{
		HTTPClient: c.http, HTTPHeader: h, Subprotocols: []string{terminalProtocol, "ticket." + token},
	})
	if res == nil || res.StatusCode != status || status == 101 && err != nil {
		c.t.Fatalf("handshake %d: %v %v", status, res, err)
	}
	return ws
}

func TestTerminalOriginReplayAndRevocation(t *testing.T) {
	node := sshtest.New(t, fixtureCommand)
	c := fixture(t)
	c.login("admin", loginPassword)
	h := c.addHost(node)
	base := "hosts/" + h.ID
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	b := c.call("POST", base+"/terminal/ticket", map[string]int{"cols": 80, "rows": 24, "revision": 1}, 200)
	var v struct {
		Ticket string `json:"ticket"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	c.ws(ctx, base, v.Ticket, "https://other.example", 403)
	ws := c.ws(ctx, base, v.Ticket, testURL, 101)
	defer ws.CloseNow()
	c.ws(ctx, base, v.Ticket, testURL, 403)
	for {
		kind, data, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if kind == websocket.MessageText && bytes.Contains(data, []byte("ready")) {
			break
		}
	}
	if err := ws.Write(ctx, websocket.MessageText, []byte(`{"type":"resize","cols":100,"rows":42}`)); err != nil {
		t.Fatal(err)
	}
	const sentinel = "interactive-password-not-for-logs"
	if err := ws.Write(ctx, websocket.MessageBinary, []byte(sentinel)); err != nil {
		t.Fatal(err)
	}
	var echo string
	for !strings.Contains(echo, sentinel) {
		_, data, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		echo += string(data)
	}
	if node.Resizes.Load() != 1 {
		t.Fatal("resize missing")
	}
	c.call("POST", "logout", nil, 204)
	if _, _, err := ws.Read(ctx); err == nil || ctx.Err() != nil {
		t.Fatal("logout did not close WebSocket", err)
	}
	if events, err := c.server.cfg.DB.Events(0, 100, nil); err != nil {
		t.Fatal(err)
	} else {
		b, _ := json.Marshal(events)
		if bytes.Contains(b, []byte(sentinel)) || bytes.Contains(b, []byte(v.Ticket)) {
			t.Fatal("terminal data in audit")
		}
	}
}

func TestDirectPeerPolicy(t *testing.T) {
	c := fixture(t)
	p, err := transport.ParseIngress("192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	// Use a private handler, avoiding changes to the running fixture.
	restricted := Server{cfg: Config{Ingress: p, TLS: c.server.cfg.TLS, Web: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })}}
	for peer, want := range map[string]int{"192.0.2.1:5555": 204, "127.0.0.1:32323": 403, "test": 403} {
		r := httptest.NewRequest("GET", testURL+"/", nil)
		r.RemoteAddr = peer
		r.Header.Set("X-Forwarded-For", "192.0.2.1")
		r.Header.Set("Forwarded", "for=192.0.2.5")
		w := httptest.NewRecorder()
		restricted.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(peer, w.Code)
		}
	}
}

func TestLocalProxy(t *testing.T) {
	p, err := transport.ParseIngress("192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	p, err = p.WithProxyDomains("portal.example,second.example")
	if err != nil {
		t.Fatal(err)
	}
	c := fixtureWithIngress(t, p)
	const local = "127.0.0.1"
	web := Server{cfg: Config{Ingress: p, TLS: c.server.cfg.TLS, Web: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })}}
	for _, tt := range []struct {
		peer, dest, host string
		want             int
	}{
		{local, local, "portal.example", 204},
		{local, local, "SECOND.example:443", 204},
		{local, local, "portal.example:11888", 403},
		{local, local, "portal.example:8443", 403},
		{local, local, "other.portal.example", 403},
		{local, local, "portal.example.evil", 403},
		{local, local, "127.0.0.1:11888", 403},
		{"192.0.2.1", local, "portal.example", 403},
		{local, "192.0.2.1", "portal.example", 403},
		{"192.0.2.1", "192.0.2.2", "127.0.0.1:11888", 204},
	} {
		addr := &net.TCPAddr{IP: net.ParseIP(tt.dest), Port: 11888}
		r := httptest.NewRequestWithContext(context.WithValue(t.Context(), http.LocalAddrContextKey, addr), "GET", testURL, nil)
		r.RemoteAddr, r.Host = tt.peer+":5000", tt.host
		r.Header.Set("X-Forwarded-For", local)
		r.Header.Set("X-Forwarded-Host", "portal.example")
		w := httptest.NewRecorder()
		web.ServeHTTP(w, r)
		if w.Code != tt.want || tt.want == 204 && !strings.Contains(w.Header().Get("Content-Security-Policy"), "wss://"+strings.TrimSuffix(tt.host, ":443")+";") {
			t.Errorf("%+v: %d", tt, w.Code)
		}
	}
	c.host, c.origin = "portal.example:443", "https://second.example"
	c.call("POST", "login", nil, 403)
	c.origin = "https://portal.example"
	a := c.login("admin", loginPassword)
	c.host, c.origin = "portal.example", "https://portal.example:443"
	c.call("POST", "session/touch", nil, 200)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "wss://127.0.0.1:11888/api/diagnostics/ws", &websocket.DialOptions{
		Host: c.host, HTTPClient: c.http,
		HTTPHeader:   http.Header{"Origin": {c.origin}, "Cookie": {c.cookie.Name + "=" + c.cookie.Value}},
		Subprotocols: []string{diagnosticProtocol, "page." + a.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	ws.CloseNow()
}
