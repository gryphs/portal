package remote

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/pkg/sftp"

	"portal/internal/linux"
)

// Exercise the real read-only preview on a separate lease. A raw
// UnitAction by itself is insufficient to authorize a service command.
func reviewService(t *testing.T, p *Pool, id string, action linux.UnitAction) linux.Change {
	t.Helper()
	var plan linux.CommandPreview
	if err := p.Tools(t.Context(), id, 1, linux.Change{}, func(_ context.Context, c *Tools) error {
		var err error
		plan, _, err = action.Preview(c)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return plan.Grant
}

func TestDenyMismatchedSFTPAccessBeforeChannelOpen(t *testing.T) {
	p, _, node := testPool(t, nil)
	change := linux.FileChange{Action: "create", Path: "/example"}.Change()
	err := p.Tools(t.Context(), "a", 1, change, func(ctx context.Context, c *Tools) error {
		for _, tc := range []struct {
			access linux.Access
			grant  linux.Change
		}{{linux.Read, change}, {linux.Write, linux.Change{}}, {"", linux.Change{}}, {"", change}} {
			if err := c.sftp(ctx, tc.access, false, tc.grant, func(*sftp.Client) error {
				t.Fatal("reached SFTP")
				return nil
			}); !errors.Is(err, linux.ErrProtected) || c.WriteStarted() {
				t.Fatal(err)
			}
		}
		return nil
	})
	if err != nil || node.Subsystems.Load() != 0 {
		t.Fatal(err)
	}
}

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
		{"requester", "192.0.2.1\x00\x00Status for the jail: sshd\nBanned IP list: \n\x00\x00\x00", ban.Change(ban.Value),
			func(_ context.Context, c *Tools) error { return linux.ChangeJail(c, ban, "192.0.2.3") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, node := testPool(t, func(_ string, in io.Reader, out, _ io.Writer) uint32 {
				io.Copy(io.Discard, in)
				io.WriteString(out, tc.response)
				return 0
			})
			grant := tc.grant
			if tc.name == "alias" {
				// The same caller also modified its copy during review. If
				// dispatch trusted that copy, the approved state would match.
				if err := p.Tools(t.Context(), "a", 1, linux.Change{}, func(_ context.Context, c *Tools) error {
					plan, _, err := svc.Preview(changedReply{c})
					grant = plan.Grant
					return err
				}); err != nil {
					t.Fatal(err)
				}
			}
			before := node.Execs.Load()
			if err := p.Tools(t.Context(), "a", 1, grant, tc.run); !errors.Is(err, linux.ErrProtected) || node.Execs.Load() != before+1 {
				t.Fatal("sent a write despite failed independent check", err)
			}
		})
	}
}

func TestFileAuthorizationBindsPayloadAndBothEnds(t *testing.T) {
	p, _, node := testPool(t, nil)
	original := linux.FileChange{Action: "create", Path: "/example", Content: "approved"}
	version := strings.Repeat("a", 64)
	change := linux.FileChange{Action: "edit", Path: original.Path, Content: "next", Version: version, Digest: version}
	altered := original
	altered.Content = "different"
	stale := change
	stale.Version = strings.Repeat("0", 64)
	src, dst := linux.RelayChanges("/from", "/to", version)
	for _, tc := range []struct {
		grant linux.Change
		work  Work
	}{
		{original.Change(), func(_ context.Context, c *Tools) error { return c.ChangeFile(altered) }},
		{change.Change(), func(_ context.Context, c *Tools) error { return c.ChangeFile(stale) }},
		{linux.UploadChange("/new", 5, version), func(_ context.Context, c *Tools) error {
			_, err := c.Upload("/new", strings.NewReader("hello"), 5, "")
			return err
		}},
		{linux.UploadChange("/new", 5, version), func(_ context.Context, c *Tools) error {
			_, err := c.Upload("/new", strings.NewReader("hello"), 5, strings.Repeat("b", 64))
			return err
		}},
		{src, func(ctx context.Context, c *Tools) error {
			return p.Tools(ctx, "other", 1, dst, func(_ context.Context, d *Tools) error {
				_, err := c.Relay(d, "/other", "/to", version, nil)
				return err
			})
		}},
	} {
		if err := p.Tools(t.Context(), "n", 1, tc.grant, tc.work); !errors.Is(err, linux.ErrProtected) || node.Subsystems.Load() != 0 {
			t.Fatal("mismatched grant reached SFTP", err)
		}
	}
}
