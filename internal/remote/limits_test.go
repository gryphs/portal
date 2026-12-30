package remote

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"portal/internal/linux"
)

// Advance only the admission clock. Transport, cache and deadline clocks
// remain real for protocol tests that intentionally exceed burst limits.
func budgetClock(l *limits) func(time.Duration) {
	var delta atomic.Int64
	start := time.Now()
	l.now = func() time.Time { return start.Add(time.Duration(delta.Load())) }
	return func(d time.Duration) { delta.Add(int64(d)) }
}

func TestRateLimitRefillAndIsolation(t *testing.T) {
	for kind, rule := range rules {
		t.Run(strconv.Itoa(kind), func(t *testing.T) {
			l := newLimits()
			advance := budgetClock(l)
			key := "host:22"
			for range rule.burst {
				slot, err := l.admit(key, activity(kind))
				if err != nil {
					t.Fatal("limited within burst", err)
				}
				slot.release()
			}
			for range 50 {
				_, err := l.admit(key, activity(kind))
				var limited *RateLimitError
				if !errors.Is(err, ErrRateLimited) || !errors.As(err, &limited) || limited.RetryAfter <= 0 || limited.Seconds() < 1 {
					t.Fatal("missing delay", err)
				}
			}
			for _, request := range []struct {
				host string
				op   activity
			}{{"other:22", activity(kind)}, {key, (activity(kind) + 1) % activities}} {
				slot, err := l.admit(request.host, request.op)
				if err != nil {
					t.Fatal("local failures starved another host or workload", err)
				}
				slot.release()
			}
			advance(time.Duration(float64(time.Second) / float64(rule.perHost)))
			slot, err := l.admit(key, activity(kind))
			if err != nil {
				t.Fatal("token did not refill", err)
			}
			slot.release()
			if _, err := l.admit(key, activity(kind)); !errors.Is(err, ErrRateLimited) {
				t.Fatal("refilled more than one token")
			}
		})
	}
}

func TestRateLimitsGlobalAndConcurrent(t *testing.T) {
	l := newLimits()
	advance := budgetClock(l)
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for i := range 100 {
		wg.Go(func() {
			slot, err := l.admit(strconv.Itoa(i), sample)
			if err == nil {
				accepted.Add(1)
				slot.release()
			} else if !errors.Is(err, ErrRateLimited) && !errors.Is(err, ErrBusy) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if int(accepted.Load()) != rules[sample].peak {
		t.Fatal("bad global cap", accepted.Load())
	}
	var held []*permit
	for i := range rules[scan].global {
		slot, err := l.admit(strconv.Itoa(i), scan)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, slot)
	}
	for _, key := range []string{"0", "new"} {
		if _, err := l.admit(key, scan); !errors.Is(err, ErrBusy) {
			t.Fatal("expected concurrency rejection", err)
		}
	}
	advance(budgetTTL)
	l.sweep()
	if len(l.hosts) != len(held) {
		t.Fatal("pruning lost active budgets or retained stale entries")
	}
	for _, slot := range held {
		slot.release()
	}
	advance(budgetTTL)
	l.sweep()
	if len(l.hosts) != 0 {
		t.Fatal("budget leak")
	}
}

func TestSFTPBytePacingAndCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLimits()
		slot, err := l.admit("node", fileTransfer)
		if err != nil {
			t.Fatal(err)
		}
		defer slot.release()
		data := make([]byte, 1<<20)
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		stream := &sftpStream{
			ctx: ctx, slot: slot, cancel: cancel, WriteCloser: sink{io.Discard},
			reader: io.LimitedReader{R: bytes.NewReader(data), N: int64(len(data) + 1)},
		}
		start := time.Now()
		if n, err := stream.Write(data); err != nil || n != len(data) {
			t.Fatal(n, err)
		}
		if n, err := io.Copy(io.Discard, stream); err != nil || n != int64(len(data)) {
			t.Fatal(n, err)
		}
		// 2 MiB total in both directions, less the initial 512 KiB burst.
		if elapsed := time.Since(start); elapsed < 93749*time.Microsecond || elapsed > 93751*time.Microsecond {
			t.Fatal("incorrect shaping", elapsed)
		}
		done := make(chan error, 1)
		go func() { _, err := stream.Write(data); done <- err }()
		synctest.Wait()
		cancel(context.Canceled)
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal("throttle ignored cancellation", err)
		}
	})
}

type sink struct{ io.Writer }

func (sink) Close() error { return nil }

func TestLimitsBeforeSSHDispatch(t *testing.T) {
	p, source, node := testPool(t, func(_ string, in io.Reader, out, _ io.Writer) uint32 {
		io.Copy(io.Discard, in)
		io.WriteString(out, listResult)
		return 0
	})
	advance := budgetClock(p.limits)
	for range 100 {
		if err := p.Tools(t.Context(), "a", 1, linux.Change{}, listServices); err != nil {
			t.Fatal(err)
		}
	}
	if node.Execs.Load() != 1 {
		t.Fatal("cache hit counted as work")
	}
	list := func(_ context.Context, c *Tools) error { _, err := c.Directory("/"); return err }
	for range rules[query].burst - 1 {
		if err := p.Tools(t.Context(), "a", 1, linux.Change{}, list); err != nil {
			t.Fatal(err)
		}
	}
	p.Invalidate("a")
	source.target.Address = "::ffff:127.0.0.1"
	if err := p.Tools(t.Context(), "b", 1, linux.Change{}, list); !errors.Is(err, ErrRateLimited) {
		t.Fatal("another inventory ID or address spelling reset the limit", err)
	}
	if node.Subsystems.Load() != int64(rules[query].burst-1) {
		t.Fatal("rejected work reached SFTP")
	}
	advance(time.Second)
	if err := p.Tools(t.Context(), "a", 1, linux.Change{}, list); err != nil {
		t.Fatal(err)
	}
}

func TestFirewallReadbackIncludedOnceInControlBudget(t *testing.T) {
	var changed atomic.Bool
	p, _, node := testPool(t, func(cmd string, in io.Reader, out, _ io.Writer) uint32 {
		io.Copy(io.Discard, in)
		switch {
		case strings.Contains(cmd, "portal:firewall\n"):
			io.WriteString(out, "22\x00firewalld\x00public\x00")
			if changed.Load() {
				io.WriteString(out, "443/tcp")
			}
			io.WriteString(out, "\x00\x00public")
			return 0
		case strings.Contains(cmd, "portal:firewalld-change"):
			changed.Store(true)
			return 74 // runtime changed, permanent update failed
		}
		return 127
	})
	budgetClock(p.limits)
	var state linux.FirewallState
	read := func(_ context.Context, c *Tools) error {
		var err error
		state, err = linux.Firewall(c)
		return err
	}
	for range rules[inspect].burst - 1 {
		if err := p.Tools(t.Context(), "a", 1, linux.Change{}, read); err != nil {
			t.Fatal(err)
		}
	}
	action := linux.FirewallChange{Backend: "firewalld", Action: "add", Version: state.Version,
		FirewallRule: linux.FirewallRule{Source: "any", Policy: "allow", Port: 443, Protocol: "tcp"}}
	err := p.Tools(t.Context(), "a", 1, action.Change(), func(ctx context.Context, c *Tools) error {
		var mismatch *linux.FirewallMismatch
		if err := linux.ChangeFirewall(c, action, 22); !errors.As(err, &mismatch) || !mismatch.Runtime || mismatch.Permanent {
			t.Fatalf("lost readback on exhausted inspection budget: %v", err)
		}
		return read(ctx, c)
	})
	if !errors.Is(err, ErrRateLimited) || node.Execs.Load() != int64(rules[inspect].burst+2) {
		t.Fatal("expected only the approved write and one readback", err, node.Execs.Load())
	}
}

func TestWriteCooldownBeforeReconnectAndPreflight(t *testing.T) {
	p, _, node := testPool(t, func(cmd string, in io.Reader, out, _ io.Writer) uint32 {
		io.Copy(io.Discard, in)
		io.WriteString(out, "Id=app.service\nNames=app.service\nLoadState=loaded\nActiveState=active\n")
		return 0
	})
	advance := budgetClock(p.limits)
	change := linux.UnitAction{Name: "app.service", Action: "restart"}
	grant := reviewService(t, p, "a", change)
	run := func() error {
		return p.Tools(t.Context(), "a", 1, grant, func(_ context.Context, c *Tools) error {
			return linux.ChangeService(c, change)
		})
	}
	for range rules[control].burst {
		if err := run(); err != nil {
			t.Fatal(err)
		}
	}
	p.Invalidate("a")
	calls, conns := node.Execs.Load(), node.Connections.Load()
	if err := run(); !errors.Is(err, ErrRateLimited) || node.Execs.Load() != calls || node.Connections.Load() != conns {
		t.Fatal("limited mutation reached the network", err)
	}
	advance(3 * time.Second)
	if err := run(); err != nil || node.Execs.Load() != calls+2 {
		t.Fatal(err)
	}
}

func TestEnrollmentBudget(t *testing.T) {
	p, source, node := testPool(t, nil)
	advance := budgetClock(p.limits)
	for range rules[testSSH].burst {
		if _, err := p.Probe(t.Context(), source.target.Endpoint); err != nil {
			t.Fatal(err)
		}
	}
	cred := Credential{Mode: "password", Password: "irrelevant"}
	source.target.Address = " ::ffff:127.0.0.1 "
	if _, err := p.Verify(t.Context(), source.target.Endpoint, source.target.Pin, cred); !errors.Is(err, ErrRateLimited) || node.AuthRequests.Load() != 0 {
		t.Fatal("credential check did not share the probe budget", err)
	}
	advance(5 * time.Second)
	if _, err := p.Probe(t.Context(), source.target.Endpoint); err != nil {
		t.Fatal(err)
	}
}

func TestSFTPGlobalByteBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLimits()
		start := time.Now()
		// Five separate endpoints fit their own bursts, but together
		// exceed the platform burst by 512 KiB.
		for i := range 5 {
			p, err := l.admit(strconv.Itoa(i), fileTransfer)
			if err != nil {
				t.Fatal(err)
			}
			for range 8 {
				if err := p.wait(t.Context(), streamChunk); err != nil {
					t.Fatal(err)
				}
			}
			p.release()
		}
		if d := time.Since(start); d < 7812*time.Microsecond || d > 7813*time.Microsecond {
			t.Fatal("wrong aggregate throughput", d)
		}
	})
}

func TestGlobalThrottleDoesNotAllocateRejectedKeys(t *testing.T) {
	l := newLimits()
	budgetClock(l)
	for i := range maxBudgetKeys + 1 {
		slot, err := l.admit(strconv.Itoa(i), testSSH)
		if i >= rules[testSSH].peak {
			if !errors.Is(err, ErrRateLimited) {
				t.Fatal(err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		slot.release()
	}
	if len(l.hosts) != rules[testSSH].peak {
		t.Fatalf("rejected keys accumulated: %d", len(l.hosts))
	}
	slot, err := l.admit("registered", query)
	if err != nil {
		t.Fatal("probes starved a new query", err)
	}
	slot.release()
}

func TestUnconfirmedScanCooldown(t *testing.T) {
	unblock := make(chan struct{})
	started := make(chan struct{})
	defer close(unblock)
	var count atomic.Int32
	p, _, node := testPool(t, func(_ string, in io.Reader, out, _ io.Writer) uint32 {
		io.Copy(io.Discard, in)
		if count.Add(1) == 1 {
			close(started)
			<-unblock // A remote process still running after local cancellation.
		}
		return 77
	})
	advance := budgetClock(p.limits)
	scanDir := func(_ context.Context, c *Tools) error {
		_, err := linux.DiskUsage(c, "/")
		return err
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.Tools(ctx, "n", 1, linux.Change{}, scanDir) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("scan did not start")
	}
	cancel()
	if err := result(t, done); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	p.Invalidate("n")
	advance(60 * time.Second)
	err := p.Tools(t.Context(), "other-id", 1, linux.Change{}, scanDir)
	var limited *RateLimitError
	if !errors.As(err, &limited) || limited.Seconds() != 5 || node.Execs.Load() != 1 {
		t.Fatal("allowed overlapping scan", err)
	}
	if err := p.Tools(t.Context(), "other-id", 1, linux.Change{}, func(_ context.Context, c *Tools) error {
		_, err := c.Directory("/")
		return err
	}); err != nil {
		t.Fatal("also suppressed unrelated reads", err)
	}
	advance(5 * time.Second)
	for range 2 {
		if err := p.Tools(t.Context(), "other-id", 1, linux.Change{}, scanDir); !errors.Is(err, linux.ErrPermission) {
			t.Fatal("retained cooldown after confirmed exit", err)
		}
	}
}

func TestChannelResourceShortage(t *testing.T) {
	p, _, node := testPool(t, nil)
	directory := func(_ context.Context, c *Tools) error {
		_, err := c.Directory("/")
		return err
	}
	node.RefuseSessions.Store(true)
	if _, err := p.Collect(t.Context(), "n", 1, nil); !errors.Is(err, ErrBusy) {
		t.Fatal("reported explicit capacity refusal as an offline host", err)
	}
	node.RefuseSessions.Store(false)
	if err := p.Tools(t.Context(), "n", 1, linux.Change{}, directory); err != nil || node.Connections.Load() != 1 {
		t.Fatal("replaced a healthy transport", err)
	}
}
