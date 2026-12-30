package api

import (
	"context"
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
		{"GET", "/read", hostOperate, true},
		{"POST", "/no-proof", hostOperate, false},
		{"POST", "/view", hostView, true},
		{"POST", "/wrong-host", hostOperate, true},
	} {
		c.server.route(tc.method+" /api/hosts/{host}"+tc.suffix, tc.permission, tc.proof, time.Second, func(q *request) (any, error) {
			if tc.suffix == "/wrong-host" {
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
