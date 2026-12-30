package remote

import (
	"context"
	"errors"
	"io"
	"strconv"
	"sync"
	"testing"
	"time"

	"portal/internal/linux"
	"portal/internal/sshtest"
)

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("condition timed out")
		}
		time.Sleep(time.Millisecond)
	}
}

func result(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("request did not finish")
		return nil
	}
}

func readLog(_ context.Context, c *Tools) error {
	lines, err := linux.Logs(c, linux.LogQuery{Source: "system", Limit: 1})
	if err != nil {
		return err
	}
	if len(lines) != 1 || lines[0].Message != "response" {
		return linux.ErrFormat
	}
	return nil
}

func TestMultiplexExecSFTPAndCancellation(t *testing.T) {
	unblock := make(chan struct{})
	release := sync.OnceFunc(func() { close(unblock) })
	defer release()
	p, source, server := testPool(t, func(_ string, in io.Reader, out, _ io.Writer) uint32 {
		io.Copy(io.Discard, in)
		<-unblock
		io.WriteString(out, "response")
		return 0
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, MaxPerHost)
	for i := range MaxPerHost - 1 {
		call := t.Context()
		if i == 0 {
			call = ctx
		}
		go func() { done <- p.Tools(call, "node", 1, linux.Change{}, readLog) }()
	}
	waitFor(t, func() bool { return server.Execs.Load() == MaxPerHost-1 })
	err := p.Tools(t.Context(), "node", 1, linux.Change{}, func(_ context.Context, c *Tools) error {
		if err := p.Tools(t.Context(), "node", 1, linux.Change{}, readLog); !errors.Is(err, ErrBusy) {
			t.Fatal("exceeded host budget", err)
		}
		_, err := c.Directory("/")
		return err
	})
	if err != nil || server.Subsystems.Load() != 1 {
		t.Fatal("SFTP blocked by exec", err)
	}
	cancel()
	if err := result(t, done); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled channel", err)
	}
	release()
	for range MaxPerHost - 2 {
		if err := result(t, done); err != nil {
			t.Fatal("sibling disrupted", err)
		}
	}
	if err := p.Tools(t.Context(), "node", 1, linux.Change{}, readLog); err != nil {
		t.Fatal(err)
	}
	if source.loads.Load() != 1 || server.Connections.Load() != 1 || server.AuthRequests.Load() != 1 || server.Globals.Load() != 0 {
		t.Fatal("unexpected SSH interaction", source.loads.Load(), server.Connections.Load(), server.AuthRequests.Load(), server.Globals.Load())
	}
}

type gatedSource struct {
	*testSource
	started chan struct{}
	proceed chan struct{}
}

func (s *gatedSource) Credential(id string, rev uint64) (Credential, error) {
	s.started <- struct{}{}
	<-s.proceed
	return s.testSource.Credential(id, rev)
}

func TestSharedDialCancellation(t *testing.T) {
	for _, invalidate := range []bool{false, true} {
		t.Run(strconv.FormatBool(invalidate), func(t *testing.T) {
			p, s, server := testPool(t, nil)
			gate := &gatedSource{s, make(chan struct{}, 2), make(chan struct{})}
			p.source = gate
			release := sync.OnceFunc(func() { close(gate.proceed) })
			defer release()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			a, b := make(chan error, 1), make(chan error, 1)
			work := func(context.Context, *Tools) error { return nil }
			go func() { a <- p.Tools(ctx, "n", 1, linux.Change{}, work) }()
			waitFor(t, func() bool { return len(gate.started) == 1 })
			go func() { b <- p.Tools(t.Context(), "n", 1, linux.Change{}, work) }()
			waitFor(t, func() bool {
				p.mu.Lock()
				defer p.mu.Unlock()
				return p.groups["n"].link.users == 2
			})
			cancel()
			if err := result(t, a); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if invalidate {
				p.Invalidate("n")
				if err := result(t, b); !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
				release()
				p.Close()
				if server.AuthRequests.Load() != 0 || server.Connections.Load() != 0 {
					t.Fatal("retired generation still dialed")
				}
				return
			}
			release()
			if err := result(t, b); err != nil || server.Connections.Load() != 1 || s.loads.Load() != 1 {
				t.Fatal("waiter did not share handshake", err)
			}
		})
	}
}

func TestDisconnectDoesNotReplayWrite(t *testing.T) {
	var server *sshtest.Server
	ready := make(chan struct{})
	p, _, node := testPool(t, func(_ string, in io.Reader, out, _ io.Writer) uint32 {
		input, _ := io.ReadAll(in)
		switch string(input) {
		case "app.service\n":
			io.WriteString(out, "Id=app.service\nNames=app.service\nLoadState=loaded\nActiveState=active\n")
		case "restart\napp.service\n":
			<-ready
			server.Disconnect()
		default:
			io.WriteString(out, "response")
		}
		return 0
	})
	server = node
	close(ready)
	change := linux.UnitAction{Action: "restart", Name: "app.service"}
	grant := reviewService(t, p, "n", change)
	err := p.Tools(t.Context(), "n", 1, grant, func(ctx context.Context, c *Tools) error {
		return linux.ChangeService(c, change)
	})
	if err == nil || node.Execs.Load() != 3 || node.Connections.Load() != 1 {
		t.Fatal("lost reply treated as success or replayed", err)
	}
	waitFor(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return len(p.groups) == 0 && p.idle == 0
	})
	if err := p.Tools(t.Context(), "n", 1, linux.Change{}, readLog); err != nil || node.Connections.Load() != 2 || node.Execs.Load() != 4 {
		t.Fatal("next operation did not reconnect", err)
	}
}

func TestToolLifetimeAndBudgets(t *testing.T) {
	p, _, server := testPool(t, nil)
	noop := func(context.Context, *Tools) error { return nil }
	advance := budgetClock(p.limits)
	for i := range MaxIdle + 1 {
		advance(time.Second)
		if err := p.Tools(t.Context(), strconv.Itoa(i), 1, linux.Change{}, noop); err != nil {
			t.Fatal(err)
		}
	}
	p.mu.Lock()
	if p.idle != MaxIdle || len(p.groups) != MaxIdle || p.groups["0"] != nil {
		t.Error("idle bound or eviction order", p.idle, len(p.groups))
	}
	for id, g := range p.groups {
		if id == "1" {
			g.link.created = time.Now().Add(-maxLifetime)
		} else {
			g.link.lastUsed = time.Now().Add(-IdleTTL)
		}
	}
	p.mu.Unlock()
	p.Sweep()
	p.mu.Lock()
	if p.idle != 0 || len(p.groups) != 0 {
		t.Error("stale connections retained")
	}
	p.mu.Unlock()
	// A terminal and a tool must never share a socket. Sweeping a live
	// channel never interrupts it, even past the maximum connection age.
	change := linux.Change{Action: "file.create", Resource: "/f"}
	err := p.Tools(t.Context(), "n", 1, change, func(_ context.Context, c *Tools) error {
		if err := p.Tools(t.Context(), "n", 1, change, noop); !errors.Is(err, ErrBusy) {
			t.Fatal("concurrent mutation", err)
		}
		p.mu.Lock()
		p.groups["n"].link.created = time.Now().Add(-maxLifetime)
		p.mu.Unlock()
		p.Sweep()
		if _, err := c.Directory("/"); err != nil {
			return err
		}
		return p.Terminal(t.Context(), "n", 1, func(ctx context.Context, term *Terminal) error {
			if term.conn == c.link.conn {
				t.Error("PTY borrowed a tool connection")
			}
			return nil
		})
	})
	if err != nil || server.Connections.Load() != MaxIdle+3 {
		t.Fatal(err)
	}
	p.Close()
	if err := p.Tools(t.Context(), "n", 1, linux.Change{}, noop); !errors.Is(err, context.Canceled) {
		t.Fatal("admitted after close", err)
	}
}

// Exercise a sequential polling cycle larger than the idle pool. All
// inventory entries use the same test endpoint, so only advance its
// admission clock. The real connections remain within the idle TTL.
func TestFleetSamplingReuse(t *testing.T) {
	const hosts = MaxIdle + 16
	p, _, node := testPool(t, func(_ string, in io.Reader, out, _ io.Writer) uint32 {
		io.Copy(io.Discard, in)
		io.WriteString(out, "cpu 100 0 50 850\x00123.45 0\x00MemTotal: 1024 kB\nMemAvailable: 256 kB\x000.10 0.30 1.5 2/128 1742\x00node\n6.8\nx86_64\x00Test\x002\nmodel name  : CPU example\x00/dev/vda 100 30 60 34% /\x00boot\x00cpu 120 0 55 925")
		return 0
	})
	advance := budgetClock(p.limits)
	for round := range 2 {
		before := node.Connections.Load()
		for i := range hosts {
			advance(SamplePeriod)
			_, err := p.Collect(t.Context(), strconv.Itoa(i), 1, nil)
			if err != nil {
				t.Fatal(err)
			}
		}
		dials, idle := node.Connections.Load()-before, p.Stats().Idle
		t.Logf("sweep %d: %d new SSH connections, %d idle", round+1, dials, idle)
		if dials != int64(hosts-round*MaxIdle) || idle != MaxIdle {
			t.Fatal("sampling displaced the established set")
		}
	}
	before := node.Connections.Load()
	if _, err := p.Collect(t.Context(), "another", 1, nil); !errors.Is(err, ErrRateLimited) || node.Connections.Load() != before {
		t.Fatal("a throttled sample tried to connect", err)
	}
	// Promote a node outside the set, then poll a different node. The
	// foreground connection should still be available.
	directory := func(_ context.Context, c *Tools) error {
		_, err := c.Directory("/")
		return err
	}
	if err := p.Tools(t.Context(), "console", 1, linux.Change{}, directory); err != nil {
		t.Fatal(err)
	}
	advance(SamplePeriod)
	if _, err := p.Collect(t.Context(), "another", 1, nil); err != nil {
		t.Fatal(err)
	}
	if err := p.Tools(t.Context(), "console", 1, linux.Change{}, directory); err != nil || node.Connections.Load() != before+2 {
		t.Fatal("lost the foreground connection", err)
	}
}
