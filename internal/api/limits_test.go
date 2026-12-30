package api

import (
	"bytes"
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
}
