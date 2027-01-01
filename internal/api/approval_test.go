package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"portal/internal/identity"
	"portal/internal/inventory"
	"portal/internal/linux"
	"portal/internal/remote"
	"portal/internal/sshtest"
)

func (c *testClient) preview(path string, data any) writePreview {
	c.t.Helper()
	b := c.call("POST", path+"/preview", data, 200)
	var p writePreview
	if err := json.Unmarshal(b, &p); err != nil || len(p.Confirmations) == 0 || p.Confirmations[0] == "" || p.Access != linux.Write || len(p.Commands) == 0 || p.Title == "" || p.Node == "" || !p.Expires.After(time.Now()) {
		c.t.Fatalf("invalid review for %s: %v", path, err)
	}
	return p
}

func (c *testClient) write(path string, data any, status int) []byte {
	c.t.Helper()
	token := c.preview(path, data).Confirmations[0]
	return c.callWithApproval("POST", path, data, status, token)
}

func (c *testClient) uploadTokens(path string, items ...uploadIntent) []string {
	c.t.Helper()
	return c.preview(path+"/upload", map[string]any{"items": items}).Confirmations
}

func TestWriteNeedsMatchingConfirmationOnly(t *testing.T) {
	c := fixture(t)
	login := c.login("admin", loginPassword)
	node := sshtest.New(t, fixtureCommand)
	h := c.addHost(node)
	base := "hosts/" + h.ID
	change := linux.UnitAction{Name: "nginx.service", Action: "restart"}
	before := node.Execs.Load()
	for _, endpoint := range []string{"services", "security/jail", "firewall", "files"} {
		args := map[string]any{
			"services":      change,
			"security/jail": linux.JailChange{Action: "maxretry", Value: "5", Expected: "4"},
			"firewall":      linux.FirewallChange{Backend: "ufw", Version: strings.Repeat("a", 64), Action: "add", FirewallRule: linux.FirewallRule{Source: "any", Family: "dual", Port: 443, Protocol: "tcp", Policy: "allow"}},
			"files":         linux.FileChange{Action: "create", Path: "/example", Content: "private text"},
		}
		if b := c.call("POST", base+"/"+endpoint, args[endpoint], 403); !bytes.Contains(b, []byte(`"code":"approval"`)) {
			t.Fatal("missing gate", endpoint)
		}
	}
	if node.Execs.Load() != before || node.Subsystems.Load() != 0 {
		t.Fatal("unapproved request reached SSH")
	}
	path := base + "/services"
	p := c.preview(path, change)
	if len(p.Steps) != 2 || p.Protocol != "SSH" || p.Steps[0].Access != linux.Read || p.Steps[1].Access != linux.Write || !strings.Contains(p.Commands[0], "restart -- nginx.service") || node.Execs.Load() != before+1 {
		t.Fatal("wrong preview")
	}
	// The click returns the reference on the write itself. No password,
	// MFA, or separate authentication request is involved.
	token := p.Confirmations[0]
	c.callWithApproval("POST", path, linux.UnitAction{Name: change.Name, Action: "stop"}, 403, token)
	c.callWithApproval("POST", path, change, 403, token)
	if node.Execs.Load() != before+1 {
		t.Fatal("mistaken grant sent commands")
	}
	token = c.preview(path, change).Confirmations[0]
	other := *c
	other.cookie = nil
	other.login("admin", loginPassword)
	other.callWithApproval("POST", path, change, 403, token)
	before = node.Execs.Load()
	c.callWithApproval("POST", path, change, 204, token)
	c.callWithApproval("POST", path, change, 403, token)
	if node.Execs.Load() != before+2 {
		t.Fatal("expected one live check and one execution")
	}
	session, err := c.server.auth.Lookup(c.cookie.Value)
	if err != nil || !session.VerifiedAt.Equal(login.VerifiedAt) {
		t.Fatal("a confirmation must not extend account authentication")
	}
	audit := string(c.call("GET", "audit", nil, 200))
	for _, secret := range []string{token, p.Confirmations[0], loginPassword, "private text", sshtest.Password} {
		if strings.Contains(audit, secret) {
			t.Fatal("sensitive audit data")
		}
	}
}

func TestToolRoutesAfterProofTimeout(t *testing.T) {
	c := fixture(t)
	login := c.login("admin", loginPassword)
	host := c.addHost(sshtest.New(t, fixtureCommand))
	dest := c.addNamedHost("web-02", sshtest.New(t, fixtureCommand))
	version := strings.Repeat("a", 64)
	// Advance only the in-process HTTP handler's clock. Leave the external
	// SSH fixture and its timers alone. Stale revisions let us observe the
	// node guard after session authorization, without any real network I/O.
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(login.VerifiedAt.Add(identity.ProofTimeout + time.Second)))
		if session, err := c.server.auth.Lookup(c.cookie.Value); err != nil || session.Fresh(time.Now()) {
			t.Fatal("expected a live session outside the proof window")
		}
		call := func(method, feature, body, revision string, status int, code string) {
			t.Helper()
			id := host.ID
			if feature == "refresh" {
				id = "missing" // Refresh accepts no revision. Stop at the sampler lookup.
			}
			req := httptest.NewRequest(method, testURL+"/api/hosts/"+id+"/"+feature, strings.NewReader(body))
			req.RemoteAddr = "127.0.0.1:2345"
			req.AddCookie(c.cookie)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", testURL)
			req.Header.Set("X-Portal-Session", login.ID)
			req.Header.Set("X-Portal-CSRF", login.CSRF)
			req.Header.Set("X-Portal-Revision", revision)
			if feature == "files/upload?path=/new" {
				req.Header.Set("Content-Type", "application/octet-stream")
				req.Header.Set("X-Portal-SHA256", version)
			}
			rec := httptest.NewRecorder()
			// Exercise the real registered route and its session middleware.
			// The listening server's lifecycle belongs to the outer clock.
			c.server.mux.ServeHTTP(rec, req)
			var result problem
			if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil || rec.Code != status || result.Code != code {
				t.Fatalf("%s %s returned %d %q, want %d %q", method, feature, rec.Code, result.Code, status, code)
			}
		}
		for _, path := range []string{"services", "services/detail?name=nginx.service", "processes", "processes/detail?pid=1",
			"logs?source=system&limit=1&priority=3", "security", "security/probe", "firewall", "network", "files?path=/", "files/text?path=/file",
			"files/checksum?path=/file&version=" + version, "files/download?path=/file"} {
			call("GET", path, "", "0", 409, "conflict")
		}
		call("POST", "disk", `{"path":"/","kind":"usage"}`, "0", 409, "conflict")
		call("POST", "security/probe", "{}", "0", 409, "conflict")
		call("POST", "refresh", "{}", "", 404, "not_found")
		for feature, body := range map[string]string{
			"services":      `{"name":"nginx.service","action":"restart"}`,
			"security/jail": `{"action":"maxretry","expected":"4","value":"5"}`,
			"firewall":      `{"action":"add","backend":"ufw","port":443,"protocol":"tcp","policy":"allow","source":"any","family":"dual","version":"` + version + `"}`,
			"files":         `{"action":"mkdir","path":"/new"}`,
			"files/relay":   `{"source":"/file","destination":"/new","target":"` + dest.ID + `","targetRevision":1,"version":"` + version + `"}`,
		} {
			call("POST", feature+"/preview", body, "0", 409, "conflict")
			call("POST", feature, body, "0", 409, "conflict")
		}
		call("POST", "files/upload/preview", `{"items":[{"path":"/new","size":1,"digest":"`+version+`"}]}`, c.rev, 200, "")
		call("POST", "files/upload?path=/new", "x", c.rev, 403, "approval")
		// The separate interactive ticket policy is still effective.
		call("POST", "terminal/ticket", "{}", c.rev, 403, "verify")
	})
}

func TestToolAccessIndependentOfRecentAuthentication(t *testing.T) {
	c := fixture(t)
	c.login("admin", loginPassword)
	h := c.addHost(sshtest.New(t, fixtureCommand))
	path := "hosts/" + h.ID + "/services"
	change := linux.UnitAction{Name: "nginx.service", Action: "restart"}
	token := c.preview(path, change).Confirmations[0]
	// Exercise the real read and write dispatcher with an active session
	// whose recent-proof window has closed.
	for _, mode := range []linux.Access{linux.Read, linux.Write} {
		session, err := c.server.auth.Lookup(c.cookie.Value)
		if err != nil {
			t.Fatal(err)
		}
		session.VerifiedAt = time.Time{}
		req := httptest.NewRequestWithContext(t.Context(), "POST", "/api/"+path, nil)
		req.SetPathValue("host", h.ID)
		req.Header.Set("X-Portal-Revision", c.rev)
		q := &request{r: req, ip: session.IP, session: session, toolHost: h.ID, toolAccess: mode}
		op := operation{access: linux.Read}
		if mode == linux.Write {
			req.Header.Set("X-Portal-Confirmation", token)
			op = mutation(change.Change())
		}
		_, err = c.server.execute(q, op, func(_ context.Context, tools *remote.Tools, _ inventory.Host) (any, error) {
			if mode == linux.Write {
				return nil, linux.ChangeService(tools, change)
			}
			return linux.Services(tools)
		})
		if err != nil {
			t.Fatal(mode, err)
		}
	}
}

func TestFileConfirmationPinsContentWithoutEcho(t *testing.T) {
	c := fixture(t)
	c.login("admin", loginPassword)
	n := sshtest.New(t, fixtureCommand)
	endpoint := "hosts/" + c.addHost(n).ID + "/files"
	entry := linux.FileChange{Action: "create", Path: "/  保留  空白 ", Content: "confidential body"}
	b := c.call("POST", endpoint+"/preview", entry, 200)
	var preview writePreview
	if err := json.Unmarshal(b, &preview); err != nil || len(preview.Confirmations) != 1 ||
		preview.Protocol != "SFTP" || len(preview.Steps) != 0 || preview.Fields[0].Value != entry.Path ||
		!preview.Fields[0].Path || bytes.Contains(b, []byte(entry.Content)) || bytes.Contains(b, []byte(sshtest.Password)) {
		t.Fatal("unsafe or inaccurate file review", err)
	}
	before := n.Subsystems.Load()
	altered := entry
	altered.Content = "different content"
	c.callWithApproval("POST", endpoint, altered, 403, preview.Confirmations[0])
	c.callWithApproval("POST", endpoint, entry, 403, preview.Confirmations[0])
	if n.Subsystems.Load() != before {
		t.Fatal("changed file content reached SFTP")
	}
	c.write(endpoint, entry, 204)
	if b := c.call("GET", "audit", nil, 200); bytes.Contains(b, []byte(entry.Content)) || bytes.Contains(b, []byte(preview.Confirmations[0])) {
		t.Fatal("file contents or confirmation in audit")
	}
}

func TestServiceChangedAfterReview(t *testing.T) {
	c := fixture(t)
	c.login("admin", loginPassword)
	var changed atomic.Bool
	var attempts atomic.Int64
	node := sshtest.New(t, func(cmd string, in io.Reader, out, stderr io.Writer) uint32 {
		if strings.Contains(cmd, "portal:service-change") {
			attempts.Add(1)
		}
		if changed.Load() && strings.Contains(cmd, "portal:service-details") {
			io.WriteString(out, "Conflicts=other.service\n")
		}
		return fixtureCommand(cmd, in, out, stderr)
	})
	path := "hosts/" + c.addHost(node).ID + "/services"
	change := linux.UnitAction{Name: "nginx.service", Action: "restart"}
	token := c.preview(path, change).Confirmations[0]
	changed.Store(true)
	c.callWithApproval("POST", path, change, 409, token)
	if attempts.Load() != 0 {
		t.Fatal("changed service executed")
	}
}

func TestApprovalBoundedAndAtomic(t *testing.T) {
	a := approvalStore{}
	live, cancel := context.WithCancel(t.Context())
	defer cancel()
	owner := reviewer{"session", "ip", "host", 1, live.Done()}
	grant := linux.UploadChange("/new", 5, strings.Repeat("a", 64))
	scope := writeScope{grant: grant}
	makeReview := func() string {
		tokens, _, err := a.review(owner, []reviewedWrite{{scope, grant}})
		if err != nil {
			t.Fatal(err)
		}
		return tokens[0]
	}
	token := makeReview()
	var wg sync.WaitGroup
	var count atomic.Int32
	if _, err := a.consume([]string{token, token}, owner, scope); !errors.Is(err, errApproval) {
		t.Fatal("duplicate header")
	}
	for i := range 4 {
		other := owner
		switch i {
		case 0:
			other.host = "other"
		case 1:
			other.session = "new"
		case 2:
			other.ip = "other"
		case 3:
			other.revision++
		}
		if _, err := a.consume([]string{token}, other, scope); !errors.Is(err, errApproval) {
			t.Fatal("changed identity", i)
		}
	}
	for range 20 {
		wg.Go(func() {
			if got, err := a.consume([]string{token}, owner, scope); err == nil && got == grant {
				count.Add(1)
			}
		})
	}
	wg.Wait()
	if count.Load() != 1 {
		t.Fatal("authorization replay")
	}
	expired := makeReview()
	key := sha256.Sum256([]byte(expired))
	v := a.pending[key]
	v.expires = time.Now()
	a.pending[key] = v
	if _, err := a.consume([]string{expired}, owner, scope); !errors.Is(err, errApproval) {
		t.Fatal("expired confirmation")
	}
	revoked := makeReview()
	makeReview()
	cancel()
	if _, err := a.consume([]string{revoked}, owner, scope); !errors.Is(err, errApproval) {
		t.Fatal("revoked session")
	}
	a.clean()
	if len(a.pending) > 0 {
		t.Fatal("stale approvals")
	}
}
