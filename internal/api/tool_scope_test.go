package api

import (
	"context"
	"errors"
	"testing"
	"time"

	"portal/internal/inventory"
	"portal/internal/linux"
	"portal/internal/remote"
	"portal/internal/sshtest"
)

func TestMisconfiguredToolHandlerCannotGrantWrite(t *testing.T) {
	c := fixture(t)
	node := sshtest.New(t, fixtureCommand)
	c.login("admin", loginPassword)
	host := c.addHost(node)
	base := "hosts/" + host.ID
	issued := node.Execs.Load()
	for _, tc := range []struct {
		method, suffix string
		permission     permission
		proof          bool
	}{
		{"GET", "/read", hostTool, true},
		{"POST", "/no-proof", hostTool, false},
		{"POST", "/view", hostView, true},
		{"POST", "/wrong-host", hostTool, true},
		{"POST", "/read-with-proof", hostTool, true},
		{"POST", "/write-no-proof", hostWrite, false},
		{"GET", "/write-on-get", hostWrite, true},
		{"POST", "/write-wrong-host", hostWrite, true},
	} {
		c.server.route(tc.method+" /api/hosts/{host}"+tc.suffix, tc.permission, tc.proof, time.Second, func(q *request) (any, error) {
			if tc.suffix == "/wrong-host" || tc.suffix == "/write-wrong-host" {
				q.r.SetPathValue("host", "another")
			}
			a := linux.UnitAction{Name: "app.service", Action: "restart"}
			return c.server.execute(q, mutation(a.Change()), func(context.Context, *remote.Tools, inventory.Host) (any, error) {
				t.Error("unapproved callback")
				return nil, nil
			})
		})
		c.call(tc.method, base+tc.suffix, nil, 403)
	}
	for _, unit := range []string{"systemd-poweroff.service", "systemd-reboot.service", "ufw.service"} {
		c.call("POST", base+"/services", linux.UnitAction{Name: unit, Action: "start"}, 403)
	}
	if node.Execs.Load() != issued {
		t.Fatal("rejected operation sent SSH command")
	}
}

func TestUncertainWriteOutcome(t *testing.T) {
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded, remote.ErrTimeout, remote.ErrLimit, remote.ErrConnect} {
		if !errors.Is(writeResult(cause, false), cause) || auditOutcome(writeResult(cause, true)) != "uncertain" || describe(writeResult(cause, true)).Code != "uncertain" {
			t.Fatal("incorrect write status", cause)
		}
	}
	if auditOutcome(writeResult(linux.ErrChanged, true)) != "failed" || auditOutcome(&linux.FirewallMismatch{Runtime: true}) != "partial" {
		t.Fatal("unexpected precondition or partial status")
	}
}
