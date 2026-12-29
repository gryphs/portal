package remote

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

func testPool(t *testing.T, exec sshtest.ExecFunc) (*Pool, *testSource, *sshtest.Server) {
	t.Helper()
	server := sshtest.New(t, exec)
	source := &testSource{target: Target{Endpoint: Endpoint{"127.0.0.1", server.Port, "root"}, Pin: server.Fingerprint, Revision: 1}}
	p := NewPool(loopback(t), source)
	t.Cleanup(p.Close)
	return p, source, server
}

func TestConnectionReuseAndInvalidation(t *testing.T) {
	p, s, server := testPool(t, func(cmd string, in io.Reader, out, stderr io.Writer) uint32 {
		io.WriteString(out, "response")
		return 0
	})
	run := func(_ context.Context, c *Connection) error {
		b, err := c.Run("test", nil, 20)
		if string(b) != "response" {
			t.Fatal("command result", string(b), err)
		}
		return err
	}
	for range 3 {
		if err := p.Use(t.Context(), "a", false, run); err != nil {
			t.Fatal(err)
		}
	}
	if s.loads.Load() != 1 || server.Connections.Load() != 1 {
		t.Fatal("no reuse")
	}
	if err := p.Use(t.Context(), "a", true, run); err != nil {
		t.Fatal(err)
	}
	if s.loads.Load() != 2 {
		t.Fatal("dedicated socket reused")
	}
	s.target.Revision++
	if err := p.Use(t.Context(), "a", false, run); err != nil {
		t.Fatal(err)
	}
	if s.loads.Load() != 3 {
		t.Fatal("stale revision used")
	}
	p.Invalidate("a")
	if err := p.Use(t.Context(), "a", false, run); err != nil {
		t.Fatal(err)
	}
	if s.loads.Load() != 4 {
		t.Fatal("invalidated socket reused")
	}
}

func TestBoundedExec(t *testing.T) {
	var calls atomic.Int64
	p, _, _ := testPool(t, func(cmd string, in io.Reader, out, stderr io.Writer) uint32 {
		calls.Add(1)
		switch cmd {
		case "oversize":
			io.WriteString(out, strings.Repeat("x", 128*1024))
			return 0
		case "nonzero":
			io.WriteString(stderr, "private error")
			return 9
		default:
			io.Copy(out, in)
			return 0
		}
	})
	if err := p.Use(t.Context(), "id", false, func(_ context.Context, c *Connection) error {
		if _, err := c.Run("oversize", nil, 512); !errors.Is(err, ErrLimit) {
			t.Fatal(err)
		}
		var exit *ExecError
		if _, err := c.Run("nonzero", nil, 512); !errors.As(err, &exit) || exit.Status != 9 || strings.Contains(err.Error(), "private") {
			t.Fatal(err)
		}
		if b, err := c.Run("echo", strings.NewReader("a"), 1); err != nil || string(b) != "a" {
			t.Fatal(err, string(b))
		}
		return ErrConnect
	}); !errors.Is(err, ErrConnect) {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Fatal("work unexpectedly retried")
	}
}

func TestCancelActiveConnection(t *testing.T) {
	p, _, _ := testPool(t, nil)
	blocked := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- p.Use(t.Context(), "a", true, func(ctx context.Context, c *Connection) error {
			session, err := c.NewSession()
			if err != nil {
				return err
			}
			defer session.Close()
			if err := session.Shell(); err != nil {
				return err
			}
			close(blocked)
			return session.Wait()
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
