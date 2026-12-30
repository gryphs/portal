package remote

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"portal/internal/linux"
	"portal/internal/sshtest"
)

type testSource struct {
	target Target
	loads  atomic.Int64
}

func (s *testSource) Target(string) (Target, error) { return s.target, nil }
func (s *testSource) Credential(string, uint64) (Credential, error) {
	s.loads.Add(1)
	return Credential{Mode: "password", Password: sshtest.Password}, nil
}

func testPool(t testing.TB, exec sshtest.ExecFunc) (*Pool, *testSource, *sshtest.Server) {
	t.Helper()
	server := sshtest.New(t, exec)
	source := &testSource{target: Target{Endpoint: Endpoint{"127.0.0.1", server.Port, "root"}, Pin: server.Fingerprint, Revision: 1}}
	p := NewPool(loopback(t), source)
	t.Cleanup(p.Close)
	return p, source, server
}

func TestConnectionReuseAndInvalidation(t *testing.T) {
	p, s, server := testPool(t, func(cmd string, in io.Reader, out, stderr io.Writer) uint32 {
		io.Copy(io.Discard, in)
		io.WriteString(out, "response")
		return 0
	})
	run := func(_ context.Context, c *Tools) error {
		b, err := linux.Logs(c, linux.LogQuery{Source: "system", Limit: 5})
		if len(b) != 1 || b[0].Message != "response" {
			t.Fatal("command result", b, err)
		}
		return err
	}
	for range 3 {
		if err := p.Tools(t.Context(), "a", 1, linux.Change{}, run); err != nil {
			t.Fatal(err)
		}
	}
	if s.loads.Load() != 1 || server.Connections.Load() != 1 {
		t.Fatal("no reuse")
	}
	if err := p.Terminal(t.Context(), "a", 1, func(context.Context, *Terminal) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if s.loads.Load() != 2 {
		t.Fatal("dedicated socket reused")
	}
	s.target.Revision++
	if err := p.Tools(t.Context(), "a", 1, linux.Change{}, run); !errors.Is(err, ErrRevision) || s.loads.Load() != 2 {
		t.Fatal("stale revision admitted", err)
	}
	if err := p.Tools(t.Context(), "a", 2, linux.Change{}, run); err != nil {
		t.Fatal(err)
	}
	if s.loads.Load() != 3 {
		t.Fatal("stale revision used")
	}
	p.Invalidate("a")
	if err := p.Tools(t.Context(), "a", 2, linux.Change{}, run); err != nil {
		t.Fatal(err)
	}
	if s.loads.Load() != 4 {
		t.Fatal("invalidated socket reused")
	}
}

func TestBoundedExec(t *testing.T) {
	var calls atomic.Int64
	p, _, _ := testPool(t, func(cmd string, in io.Reader, out, stderr io.Writer) uint32 {
		input, _ := io.ReadAll(in)
		calls.Add(1)
		switch string(input) {
		case "1\n":
			io.WriteString(out, strings.Repeat("x", 128*1024))
		case "2\n":
			io.WriteString(stderr, strings.Repeat("x", stderrLimit+1))
		case "3\n":
			io.WriteString(stderr, "private error")
			return 9
		default:
			out.Write(input)
		}
		return 0
	})
	if err := p.Tools(t.Context(), "id", 1, linux.Change{}, func(_ context.Context, c *Tools) error {
		if _, err := c.Run(linux.Command{}); !errors.Is(err, linux.ErrInput) {
			t.Fatal("zero command admitted", err)
		}
		for _, pid := range []string{"1", "2"} {
			if _, err := linux.InspectProcess(c, pid, ""); !errors.Is(err, ErrLimit) {
				t.Fatal(err)
			}
		}
		var exit *linux.ExecError
		if _, err := linux.InspectProcess(c, "3", ""); !errors.As(err, &exit) || exit.Status != 9 || strings.Contains(err.Error(), "private") {
			t.Fatal(err)
		}
		b, err := linux.Logs(c, linux.LogQuery{Source: "auth", Limit: 2})
		if err != nil || len(b) != 2 || b[0].Message != "auth" || b[1].Message != "2" {
			t.Fatal(err, b)
		}
		return ErrConnect
	}); !errors.Is(err, ErrConnect) {
		t.Fatal(err)
	}
	if calls.Load() != 4 {
		t.Fatal("work unexpectedly retried")
	}
}

func TestCancelActiveConnection(t *testing.T) {
	p, _, _ := testPool(t, nil)
	blocked := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- p.Terminal(t.Context(), "a", 1, func(ctx context.Context, c *Terminal) error {
			other := *c
			if _, err := c.Start(0, 80, io.Discard); !errors.Is(err, ErrTarget) {
				t.Error("invalid PTY size", err)
			}
			if _, err := c.Start(24, 80, io.Discard); err != nil {
				return err
			}
			if _, err := other.Start(24, 80, io.Discard); !errors.Is(err, ErrTarget) {
				t.Error("duplicated PTY", err)
			}
			if err := c.WindowChange(251, 80); !errors.Is(err, ErrTarget) {
				t.Error("invalid resize", err)
			}
			close(blocked)
			c.Wait()
			return ctx.Err()
		})
	}()
	select {
	case <-blocked:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(3 * time.Second):
		t.Fatal("no connection")
	}
	p.Invalidate("a")
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("connection not canceled")
	}
}

func TestToolWriteScope(t *testing.T) {
	var commands atomic.Int64
	p, _, _ := testPool(t, func(cmd string, in io.Reader, out, stderr io.Writer) uint32 {
		input, _ := io.ReadAll(in)
		switch {
		case strings.Contains(cmd, "portal:service-details"):
			io.WriteString(out, "Id=app.service\nNames=app.service\nLoadState=loaded\nActiveState=active\n")
		case strings.Contains(cmd, "portal:service-change"):
			if string(input) != "restart\napp.service\n" || strings.Contains(cmd, "app.service") {
				t.Error("argument not isolated")
			}
			commands.Add(1)
		default:
			t.Error("unapproved command")
		}
		return 0
	})
	advance := budgetClock(p.limits)
	a := linux.UnitAction{Name: "app.service", Action: "restart"}
	file := linux.FileChange{Action: "create", Path: "/file", Content: "data"}
	for _, grant := range []linux.Change{{}, {Action: "service.start", Resource: a.Name}, {Action: a.Change().Action, Resource: "other.service"}, file.Change(), a.Change()} {
		advance(3 * time.Second)
		err := p.Tools(t.Context(), "id", 1, grant, func(_ context.Context, c *Tools) error {
			return linux.ChangeService(c, a)
		})
		if !errors.Is(err, linux.ErrProtected) || commands.Load() != 0 {
			t.Fatal("mismatched grant was used", err)
		}
	}
	var saved *Tools
	err := p.Tools(t.Context(), "id", 1, reviewService(t, p, "id", a), func(_ context.Context, c *Tools) error {
		saved = c
		other := *c
		if err := c.ChangeFile(file); !errors.Is(err, linux.ErrProtected) {
			t.Fatal("service grant applied to SFTP", err)
		}
		if err := linux.ChangeService(c, a); err != nil {
			t.Fatal(err)
		}
		return linux.ChangeService(&other, a)
	})
	if !errors.Is(err, linux.ErrProtected) || commands.Load() != 1 {
		t.Fatal("write repeated", err, commands.Load())
	}
	if err := linux.ChangeService(saved, a); !errors.Is(err, context.Canceled) {
		t.Fatal("outlived callback", err)
	}
}

func TestSFTPWriteScope(t *testing.T) {
	p, _, _ := testPool(t, nil)
	a := linux.FileChange{Action: "create", Path: "/file", Content: "ok"}
	for _, grant := range []linux.Change{{}, {Action: "file.create", Resource: "/other"}, a.Change()} {
		err := p.Tools(t.Context(), "id", 1, grant, func(_ context.Context, c *Tools) error {
			return c.ChangeFile(a)
		})
		if grant == a.Change() {
			if err != nil {
				t.Fatal(err)
			}
		} else if !errors.Is(err, linux.ErrProtected) {
			t.Fatal("wrong file grant", err)
		}
	}
	if err := p.Tools(t.Context(), "id", 1, linux.Change{}, func(_ context.Context, c *Tools) error {
		f, err := c.ReadText(a.Path)
		if f.Content != a.Content {
			t.Fatal("wrong content", err)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRejectedCredentialCooldown(t *testing.T) {
	p, s, node := testPool(t, nil)
	s.target.User = "unregistered"
	run := func() error {
		return p.Tools(t.Context(), "a", s.target.Revision, linux.Change{}, func(context.Context, *Tools) error { return nil })
	}
	for range 3 {
		if err := run(); !errors.Is(err, ErrAuth) {
			t.Fatal("expected a refusal", err)
		}
	}
	err := p.Terminal(t.Context(), "a", 1, func(context.Context, *Terminal) error { return nil })
	if !errors.Is(err, ErrAuth) || s.loads.Load() != 1 || node.AuthRequests.Load() != 1 {
		t.Fatal("resent a refused credential", err)
	}
	p.mu.Lock()
	p.groups["a"].rejected.until = time.Now().Add(-time.Second)
	p.mu.Unlock()
	p.Sweep()
	p.mu.Lock()
	retained := len(p.groups)
	p.mu.Unlock()
	if retained != 0 {
		t.Fatal("retained expired refusal")
	}
	if err := run(); !errors.Is(err, ErrAuth) || node.AuthRequests.Load() != 2 {
		t.Fatal("cooldown did not expire", err)
	}
	s.target.User = "root"
	s.target.Revision++
	if err := run(); err != nil || node.AuthRequests.Load() != 3 {
		t.Fatal("refusal crossed revisions", err)
	}
}

func TestProbeReservesOneInspectionBeforeDialing(t *testing.T) {
	p, source, node := testPool(t, func(cmd string, in io.Reader, out, _ io.Writer) uint32 {
		if n, err := io.Copy(io.Discard, in); err != nil || n != 0 || !strings.Contains(cmd, "# portal:posture") {
			return 64
		}
		io.WriteString(out, sshtest.Posture(time.Now(), sshtest.Quiet))
		return 0
	})
	advance := budgetClock(p.limits)
	if _, err := p.ProbeSecurity(t.Context(), "a", 2); !errors.Is(err, ErrRevision) || node.Connections.Load() != 0 {
		t.Fatal("wrong inventory revision reached network", err)
	}
	for range rules[inspect].burst {
		s, err := p.ProbeSecurity(t.Context(), "a", 1)
		if err != nil || !s.Accounts.Available() {
			t.Fatal("inspection charged more than once", err)
		}
	}
	if node.Execs.Load() != int64(rules[inspect].burst) || node.Connections.Load() != 1 {
		t.Fatal("unexpected cache or reconnect")
	}
	p.Invalidate("a")
	if _, err := p.ProbeSecurity(t.Context(), "a", 1); !errors.Is(err, ErrRateLimited) || node.Connections.Load() != 1 || source.loads.Load() != 1 {
		t.Fatal("limited probe reached SSH", err)
	}
	advance(time.Second)
	if _, err := p.ProbeSecurity(t.Context(), "a", 1); err != nil || node.Connections.Load() != 2 {
		t.Fatal(err)
	}
}
