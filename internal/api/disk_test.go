package api

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"portal/internal/linux"
	"portal/internal/sshtest"
)

func TestDiskSessionLifetime(t *testing.T) {
	var cache diskCache
	key := diskKey{"login", "host", 1}
	now := time.Now()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	save := func(path string, elapsed time.Duration, mode string) diskResult {
		return cache.save(key, ctx, diskScan{Kind: "usage", Session: mode}, linux.DiskReport{Path: path}, now.Add(elapsed))
	}
	first := save("/", 0, "reuse")
	last := save("/var", 29*time.Minute, "reuse")
	if !last.Expires.Equal(now.Add(30*time.Minute)) || !last.Expires.Equal(first.Expires) {
		t.Fatal("drilling down extended the session")
	}
	for _, other := range []diskKey{{"login", "other", 1}, {"login", "host", 2}, {"other", "host", 1}} {
		if len(cache.read(other, now)) != 0 {
			t.Fatal("disk results crossed login, host or revision")
		}
	}
	if len(cache.read(key, first.Expires.Add(-time.Millisecond))) != 2 || len(cache.read(key, first.Expires)) != 0 || cache.size != 0 {
		t.Fatal("session did not expire at the fixed deadline")
	}
	save("/", 31*time.Minute, "reuse")
	fresh := save("/var", 32*time.Minute, "refresh")
	if got := cache.read(key, fresh.Checked); len(got) != 1 || got[0].Path != "/var" || !got[0].Expires.Equal(now.Add(62*time.Minute)) {
		t.Fatal("refresh did not replace the entire session")
	}
	cancel()
	cache.clean()
	if len(cache.sessions) != 0 || cache.size != 0 {
		t.Fatal("revoked login retained results")
	}
}

func TestDiskCacheBudget(t *testing.T) {
	var cache diskCache
	now := time.Now()
	report := linux.DiskReport{Items: make([]linux.DiskItem, 100)}
	for i := range report.Items {
		report.Items[i].Path = strings.Repeat("x", 4096)
	}
	for rev := range uint64(10) {
		key := diskKey{"login", "host", rev}
		for i := range 25 {
			report.Total = uint64(i)
			cache.save(key, t.Context(), diskScan{}, report, now.Add(time.Duration(rev)*time.Minute))
		}
		results := cache.read(key, now.Add(time.Duration(rev)*time.Minute))
		if len(results) >= 25 || results[len(results)-1].Total != 24 || cache.size > diskCacheLimit {
			t.Fatal("oversized cache or newest scan missing")
		}
	}
	if len(cache.sessions) >= 10 {
		t.Fatal("global cache limit ignored")
	}
}

func TestDiskSessionRoutes(t *testing.T) {
	var scans atomic.Int32
	node := sshtest.New(t, func(cmd string, in io.Reader, out, stderr io.Writer) uint32 {
		if strings.Contains(cmd, "portal:disk") {
			scans.Add(1)
			if strings.Contains(cmd, "-type f") {
				io.Copy(io.Discard, in)
				io.WriteString(out, "3489660928\t./archive.tar\x00\x00portal-status=1\x00")
				return 0
			}
		}
		return fixtureCommand(cmd, in, out, stderr)
	})
	c := fixture(t)
	c.login("admin", loginPassword)
	h := c.addHost(node)
	path := "hosts/" + h.ID + "/disk"
	list := func(c *testClient) []diskResult {
		t.Helper()
		var result []diskResult
		if err := json.Unmarshal(c.call("GET", path+"/session", nil, 200), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	if len(list(c)) != 0 {
		t.Fatal("unexpected initial session")
	}
	req := diskScan{Path: "/", Kind: "usage", Session: "reuse"}
	first := c.call("POST", path, req, 200)
	req.MinMiB = 500 // Not a parameter of du.
	if string(first) != string(c.call("POST", path, req, 200)) || scans.Load() != 1 {
		t.Fatal("identical request invoked du again")
	}
	other := *c
	other.cookie = nil
	other.login("admin", loginPassword)
	if len(list(&other)) != 0 {
		t.Fatal("same account, different login observed a result")
	}
	other.rev = "2"
	other.call("GET", path+"/session", nil, 409)
	other.call("POST", path, req, 409)
	other.rev = ""
	other.call("GET", path+"/session", nil, 409)
	other.call("POST", path, req, 409)
	req.Kind = "large"
	c.call("POST", path, req, 200)
	req.MinMiB = 100
	c.call("POST", path, req, 200)
	c.call("POST", path, req, 200)
	if got := list(c); len(got) != 3 || !got[1].Partial || got[2].MinMiB != 100 || scans.Load() != 3 {
		t.Fatal("mode, threshold or partial results not preserved")
	}
	req.Session = "refresh"
	c.call("POST", path, req, 429)
	if len(list(c)) != 3 || scans.Load() != 3 {
		t.Fatal("rate-limited refresh destroyed the old session")
	}
	req.Session = "reuse"
	c.call("POST", path, req, 200)
	c.call("POST", "logout", nil, 204)
	c.call("GET", path+"/session", nil, 401)
}
