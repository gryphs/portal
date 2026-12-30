package remote

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"portal/internal/linux"
)

// Model a tool accidentally changing its copy of a live response, e.g.
// while redacting before presentation. The lease must retain independent
// data for the final safety decision.
type changedReply struct{ *Tools }

func (r changedReply) Run(c linux.Command) ([]byte, error) {
	out, err := r.Tools.Run(c)
	if at := bytes.Index(out, []byte("ssh.service")); at >= 0 {
		copy(out[at:], "abc.service")
	}
	return out, err
}

func TestLastCheckCannotBeReplacedByTool(t *testing.T) {
	svc := linux.UnitAction{Name: "app.service", Action: "restart"}
	ban := linux.JailChange{Action: "banip", Value: "192.0.2.2"}
	for _, tc := range []struct {
		name, response string
		grant          linux.Change
		run            Work
	}{
		{"alias", "Id=app.service\nNames=app.service ssh.service\nLoadState=loaded\nActiveState=active\n", svc.Change(),
			func(_ context.Context, c *Tools) error { return linux.ChangeService(changedReply{c}, svc) }},
		{"requester", "192.0.2.1\x00\x00Status for the jail: sshd\x00\x00\x00", ban.Change(ban.Value),
			func(_ context.Context, c *Tools) error { return linux.ChangeJail(c, ban, "192.0.2.3") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, node := testPool(t, func(_ string, in io.Reader, out, _ io.Writer) uint32 {
				io.Copy(io.Discard, in)
				io.WriteString(out, tc.response)
				return 0
			})
			if err := p.Tools(t.Context(), "a", 1, tc.grant, tc.run); !errors.Is(err, linux.ErrProtected) || node.Execs.Load() != 1 {
				t.Fatal("sent a write despite failed independent check", err)
			}
		})
	}
}
