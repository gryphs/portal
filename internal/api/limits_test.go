package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"portal/internal/remote"
	"portal/internal/sshtest"
)

func TestSSHRateLimitResponse(t *testing.T) {
	w := httptest.NewRecorder()
	reject(w, fmt.Errorf("private: %w", &remote.RateLimitError{RetryAfter: time.Second + time.Millisecond}))
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "2" ||
		!bytes.Contains(w.Body.Bytes(), []byte("ssh_rate_limit")) || bytes.Contains(w.Body.Bytes(), []byte("private")) {
		t.Fatal("unexpected response", w.Code, w.Header(), w.Body)
	}
}

func TestScanRateLimitProtectsNode(t *testing.T) {
	node := sshtest.New(t, fixtureCommand)
	c := fixture(t)
	c.login("admin", loginPassword)
	h := c.addHost(node)
	base := "hosts/" + h.ID
	req := map[string]any{"path": "/", "kind": "usage"}
	for range 3 {
		c.call("POST", base+"/disk", req, 200)
	}
	calls := node.Execs.Load()
	for range 2 {
		b := c.call("POST", base+"/disk", req, 429)
		if !bytes.Contains(b, []byte("ssh_rate_limit")) || node.Execs.Load() != calls {
			t.Fatal("denied scan reached server", string(b))
		}
	}
	c.call("GET", base+"/services", nil, 200)
	c.call("GET", base+"/services", nil, 200)
	c.call("GET", base+"/files?path=/", nil, 200)
	if node.Execs.Load() != calls+1 || node.Subsystems.Load() != 1 || node.Globals.Load() != 0 {
		t.Fatal("independent reads unavailable or not reused")
	}
	var info struct {
		SSH remote.Stats `json:"sshTools"`
	}
	if err := json.Unmarshal(c.call("GET", "system", nil, 200), &info); err != nil {
		t.Fatal(err)
	}
	stats := info.SSH
	if stats.RateLimited != 2 || stats.CacheHits != 1 || stats.Idle != 1 || stats.InUse != 0 ||
		stats.HostMiB != 16 || stats.TotalMiB != 64 || stats.Reused < 5 || node.Execs.Load() != calls+1 {
		t.Fatalf("unexpected aggregate SSH stats %+v", stats)
	}
}

func TestToolAdmissionSharedAcrossLogins(t *testing.T) {
	c := fixture(t)
	user := c.login("admin", loginPassword)
	node := sshtest.New(t, fixtureCommand)
	h := c.addHost(node)
	second := *c
	second.cookie = nil
	second.login("admin", loginPassword)
	base := "hosts/" + h.ID
	c.call("GET", base+"/services", nil, 200)
	calls := node.Execs.Load()
	// Hold 12 requests from the same account. The next requests must
	// fail before serving a cached response or decoding a malformed body.
	var release []func()
	defer func() {
		for _, end := range release {
			end()
		}
	}()
	for range 12 {
		end, err := c.server.nodes.BeginToolRequest(user.Profile.ID)
		if err != nil {
			t.Fatal(err)
		}
		release = append(release, end)
	}
	second.call("GET", base+"/services", nil, 429)
	second.call("POST", base+"/files", map[string]string{"bad": "value"}, 429)
	second.call("POST", base+"/refresh", nil, 429)
	second.call("GET", "system", nil, 200)
	if node.Execs.Load() != calls {
		t.Fatal("account throttle reached SSH")
	}
	release[0]()
	release = release[1:]
	second.call("GET", base+"/services", nil, 200)
}
