package api

import (
	"encoding/json"
	"testing"
	"time"

	"portal/internal/alerts"
	"portal/internal/sshtest"
)

func TestAlertsAPIBoundaries(t *testing.T) {
	node := sshtest.New(t, fixtureCommand)
	c := fixture(t)
	c.login("admin", loginPassword)
	h := c.addHost(node)
	base := "hosts/" + h.ID + "/alerts/"
	fetch := func() alerts.Report {
		t.Helper()
		var r alerts.Report
		if err := json.Unmarshal(c.call("GET", "alerts", nil, 200), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	rules := fetch().Rules
	rules.Consecutive = 0
	c.call("PUT", "alerts/rules", rules, 400)
	rules.Consecutive = 1
	c.call("PUT", "alerts/rules", rules, 200)
	c.call("PUT", "alerts/rules", rules, 409)
	if err := c.server.sampler.Alerts().Observe(alerts.Observation{Host: h.ID, Revision: h.Revision, At: time.Now().UTC().Add(time.Minute), Status: "online", CPU: 99}); err != nil {
		t.Fatal(err)
	}
	if got := fetch(); got.Pending != 1 || got.Active[0].Kind != "cpu" {
		t.Fatal(got)
	}
	c.rev = "2"
	c.call("POST", base+"silence", map[string]int{"minutes": 30}, 409)
	c.rev = "1"
	c.call("POST", base+"silence", map[string]int{"minutes": 30}, 204)
	muted := fetch()
	if muted.Pending != 0 || muted.Muted != 1 || len(muted.Silences) != 1 {
		t.Fatal(muted)
	}
	c.call("POST", base+"silence", map[string]string{"previous": muted.Silences[0].ID}, 400)
	c.call("POST", base+"silence", map[string]any{"previous": muted.Silences[0].ID, "minutes": 0}, 204)
	ack := map[string]string{"id": muted.Active[0].ID}
	c.call("POST", base+"ack", ack, 204)
	c.call("POST", base+"ack", ack, 409)
	c.call("GET", "alerts/summary", nil, 200)
	c.call("POST", "members", map[string]any{"name": "read", "role": "viewer", "password": loginPassword}, 200)
	other := *c
	other.cookie = nil
	other.login("read", loginPassword)
	other.call("PUT", "password", map[string]string{"oldPassword": loginPassword, "newPassword": loginPassword + "!"}, 204)
	other.login("read", loginPassword+"!")
	var report alerts.Report
	if err := json.Unmarshal(other.call("GET", "alerts", nil, 200), &report); err != nil || report.Open != 0 || len(report.Active) != 0 {
		t.Fatal(err)
	}
	other.call("GET", "alerts?host="+h.ID, nil, 403)
	other.call("POST", base+"ack", ack, 403)
	other.call("POST", base+"silence", map[string]int{"minutes": 30}, 403)
	other.call("PUT", "alerts/rules", rules, 403)
	c.call("DELETE", "hosts/"+h.ID, map[string]int{"revision": 1}, 204)
	if report := fetch(); report.Open != 0 || len(report.Silences) != 0 {
		t.Fatal(report)
	}
}
