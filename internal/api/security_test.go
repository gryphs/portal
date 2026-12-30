package api

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"portal/internal/monitor"
	"portal/internal/sshtest"
)

func TestSecurityProbeScopeAndRefresh(t *testing.T) {
	c := fixture(t)
	c.login("admin", loginPassword)
	node := sshtest.New(t, fixtureCommand)
	h := c.addHost(node)
	base := "hosts/" + h.ID + "/security/probe"
	execs := node.Execs.Load()
	for range 3 {
		var report monitor.SecurityState
		if err := json.Unmarshal(c.call("GET", base, nil, 200), &report); err != nil || report.Checking ||
			report.Latest == nil || report.Latest.SSH == nil || report.Latest.SSH.Accepted != 5 ||
			report.Latest.SSH.Failed != 28 || len(report.Latest.Planes) != 5 || report.Latest.High != 2 ||
			len(report.History) != 1 || report.History[0].Manual || report.Next == nil || report.Stale {
			t.Fatalf("initial scheduled probe: %+v %v", report, err)
		}
	}
	denied := *c
	denied.rev = "2"
	denied.call("GET", base, nil, 409)
	denied.call("POST", base, struct{}{}, 409)
	denied.rev = c.rev
	denied.csrf = ""
	denied.call("POST", base, struct{}{}, 403)
	denied.origin = "https://invalid.example"
	denied.call("GET", base, nil, 403)
	c.call("POST", base, map[string]string{"command": "unapproved"}, 400)
	c.call("GET", base+"?node=b", nil, 400)
	for _, path := range []string{"hosts", "hosts/" + h.ID, "metrics"} {
		data := c.call("GET", path, nil, 200)
		if path == "hosts" && !bytes.Contains(data, []byte(`"security":{"level":"high"`)) {
			t.Fatal("missing fleet summary")
		}
		if bytes.Contains(data, []byte("198.51.100.27")) || bytes.Contains(data, []byte("cache-sync.service")) {
			t.Fatal("evidence leaked through", path)
		}
	}
	if node.Execs.Load() != execs {
		t.Fatal("reading or rejecting a report caused a remote command")
	}
	var report monitor.SecurityState
	if err := json.Unmarshal(c.call("POST", base, struct{}{}, 200), &report); err != nil || report.ManualAfter == nil || len(report.History) != 2 || !report.History[1].Manual {
		t.Fatal("manual probe", report, err)
	}
	history, err := json.Marshal(report.History)
	if err != nil || len(report.History[0].Planes) != 5 || report.History[0].Planes[0].ID != "ssh" || report.History[0].Planes[0].High != 1 ||
		report.History[1].Planes[2].Complete != 1 || report.Latest.Total != 10 {
		t.Fatal("missing plane summary", err)
	}
	for _, private := range []string{"198.51.100.27", "cache-sync.service", "deploy", "findings", "events", "cron.d/cleanup"} {
		if bytes.Contains(history, []byte(private)) {
			t.Fatal("detailed evidence in history")
		}
	}
	c.call("POST", base, struct{}{}, 429)
	if node.Execs.Load() != execs+1 {
		t.Fatal("manual probe dispatched more than once")
	}
	audit := string(c.call("GET", "audit", nil, 200))
	if !strings.Contains(audit, "security.probe") || strings.Contains(audit, "198.51.100.27") || strings.Contains(audit, "cache-sync.service") {
		t.Fatal("unexpected security audit")
	}
	c.call("POST", "members", map[string]any{"name": "limited", "role": "operator", "password": loginPassword}, 200)
	other := *c
	other.cookie = nil
	other.login("limited", loginPassword)
	other.call("PUT", "password", map[string]string{"oldPassword": loginPassword, "newPassword": loginPassword + "!"}, 204)
	other.login("limited", loginPassword+"!")
	other.call("GET", base, nil, 403)
	other.call("POST", base, struct{}{}, 403)
}

func TestSecurityProbeFailureRetainsLastReport(t *testing.T) {
	c := fixture(t)
	c.login("admin", loginPassword)
	var failed atomic.Bool
	node := sshtest.New(t, func(cmd string, in io.Reader, out, stderr io.Writer) uint32 {
		if strings.Contains(cmd, "portal:posture") && failed.Load() {
			io.WriteString(out, "fixture-only-private-output")
			io.WriteString(stderr, "fixture-only-private-failure")
			return 77
		}
		return fixtureCommand(cmd, in, out, stderr)
	})
	h := c.addHost(node)
	base := "hosts/" + h.ID + "/security/probe"
	failed.Store(true)
	b := c.call("POST", base, struct{}{}, 403)
	state := c.call("GET", base, nil, 200)
	var report monitor.SecurityState
	if err := json.Unmarshal(state, &report); err != nil || !report.Stale || report.Reason != "denied" || report.Latest == nil ||
		len(report.History) != 2 || report.History[1].Reason != "denied" || len(report.History[1].Planes) != 0 || bytes.Contains(state, []byte("fixture-only-private")) || bytes.Contains(b, []byte("fixture-only-private")) {
		t.Fatal("failure handling", report, err)
	}
}
