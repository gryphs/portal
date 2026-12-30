package remote

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"portal/internal/linux"
)

const listResult = "app.service loaded active running Example\n\x00app.service enabled enabled\n"

func listServices(_ context.Context, c *Tools) error {
	items, err := linux.Services(c)
	if err != nil {
		return err
	}
	if len(items) != 1 || items[0].Name != "app.service" {
		return linux.ErrFormat
	}
	return nil
}

func TestCoalesceCacheAndExpiry(t *testing.T) {
	unblock := make(chan struct{})
	release := sync.OnceFunc(func() { close(unblock) })
	defer release()
	p, _, node := testPool(t, func(_ string, in io.Reader, out, _ io.Writer) uint32 {
		io.Copy(io.Discard, in)
		<-unblock
		io.WriteString(out, listResult)
		return 0
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	results := make(chan error, MaxPerHost)
	go func() { results <- p.Tools(ctx, "n", 1, linux.Change{}, listServices) }()
	waitFor(t, func() bool { return node.Execs.Load() == 1 })
	for range MaxPerHost - 1 {
		go func() { results <- p.Tools(t.Context(), "n", 1, linux.Change{}, listServices) }()
	}
	p.mu.Lock()
	cache := &p.groups["n"].link.cache
	p.mu.Unlock()
	waitFor(t, func() bool {
		cache.mu.Lock()
		defer cache.mu.Unlock()
		for _, r := range cache.reads {
			return r.waiters == MaxPerHost
		}
		return false
	})
	if s := p.Stats(); s.Active != MaxPerHost || s.Idle != 0 || s.InUse != 1 || s.Coalesced != MaxPerHost-1 {
		t.Fatalf("in-flight stats %+v", s)
	}
	cancel()
	if err := result(t, results); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	release()
	for range MaxPerHost - 1 {
		if err := result(t, results); err != nil {
			t.Fatal("canceled the shared read", err)
		}
	}
	list := func(id string) {
		if err := p.Tools(t.Context(), id, 1, linux.Change{}, listServices); err != nil {
			t.Fatal(err)
		}
	}
	list("n")
	if node.Execs.Load() != 1 || node.Connections.Load() != 1 {
		t.Fatal("same read missed coalescing or cache")
	}
	if s := p.Stats(); s.Active != 0 || s.Idle != 1 || s.Reused != MaxPerHost || s.CacheHits != 1 {
		t.Fatalf("cache stats %+v", s)
	}
	cache.mu.Lock()
	for key, e := range cache.entries {
		e.expires = time.Now().Add(-time.Second)
		cache.entries[key] = e
	}
	cache.mu.Unlock()
	p.Sweep()
	list("n")
	list("other")
	p.Invalidate("n")
	list("n")
	if node.Execs.Load() != 4 || node.AuthRequests.Load() != 3 {
		t.Fatal("cache survived expiry, cross-host use or invalidation", node.Execs.Load())
	}
}

func TestFailedReadsNotCached(t *testing.T) {
	var n atomic.Int64
	p, _, node := testPool(t, func(_ string, in io.Reader, out, _ io.Writer) uint32 {
		io.Copy(io.Discard, in)
		switch n.Add(1) {
		case 1:
			return 77
		case 2:
			io.WriteString(out, "missing delimiter")
		case 3:
			io.WriteString(out, strings.Repeat("\n", maxCachedBytes)+listResult)
		default:
			io.WriteString(out, listResult)
		}
		return 0
	})
	for _, want := range []error{linux.ErrPermission, linux.ErrFormat, nil, nil, nil} {
		if err := p.Tools(t.Context(), "n", 1, linux.Change{}, listServices); !errors.Is(err, want) {
			t.Fatal(err)
		}
	}
	if n.Load() != 4 || node.Connections.Load() != 1 {
		t.Fatal("cached invalid data or churned a healthy connection", n.Load())
	}
}

func TestWriteAlwaysChecksLiveAliases(t *testing.T) {
	var protected atomic.Bool
	p, _, node := testPool(t, func(cmd string, in io.Reader, out, _ io.Writer) uint32 {
		raw, _ := io.ReadAll(in)
		if !strings.Contains(cmd, "portal:service-details") {
			t.Error("unsafe write reached server")
			return 1
		}
		name := strings.TrimSpace(string(raw))
		names := name
		if protected.Load() {
			names += " sshd.service"
		}
		fmt.Fprintf(out, "Id=%s\nNames=%s\nLoadState=loaded\nActiveState=active\n", name, names)
		return 0
	})
	read := func(name string) bool {
		var d linux.UnitDetails
		err := p.Tools(t.Context(), "n", 1, linux.Change{}, func(_ context.Context, c *Tools) error {
			var err error
			d, err = linux.InspectService(c, name)
			return err
		})
		if err != nil || d.Name != name {
			t.Fatal("wrong key", err)
		}
		return d.Protected
	}
	if read("app.service") || read("another.service") || read("app.service") || node.Execs.Load() != 2 {
		t.Fatal("wrong cache contents")
	}
	change := linux.UnitAction{Action: "restart", Name: "app.service"}
	grant := reviewService(t, p, "n", change)
	protected.Store(true)
	err := p.Tools(t.Context(), "n", 1, grant, func(ctx context.Context, c *Tools) error {
		return linux.ChangeService(c, change)
	})
	if !errors.Is(err, linux.ErrProtected) || !read("app.service") || node.Execs.Load() != 4 {
		t.Fatal("write skipped preflight or failed to invalidate", err, node.Execs.Load())
	}
}

func TestOlderReadCannotRefillAfterWrite(t *testing.T) {
	blocked := make(chan struct{})
	unblock := make(chan struct{})
	release := sync.OnceFunc(func() { close(unblock) })
	defer release()
	var lists atomic.Int64
	p, _, _ := testPool(t, func(cmd string, in io.Reader, out, _ io.Writer) uint32 {
		io.Copy(io.Discard, in)
		switch {
		case strings.Contains(cmd, "portal:services"):
			if lists.Add(1) == 1 {
				close(blocked)
				<-unblock
				io.WriteString(out, listResult)
			} else {
				io.WriteString(out, strings.Replace(listResult, "active running", "inactive dead", 1))
			}
		case strings.Contains(cmd, "portal:service-details"):
			io.WriteString(out, "Id=app.service\nNames=app.service\nLoadState=loaded\nActiveState=active\n")
		case strings.Contains(cmd, "portal:service-change"):
		default:
			t.Error("unexpected operation")
		}
		return 0
	})
	done := make(chan error, 1)
	go func() { done <- p.Tools(t.Context(), "n", 1, linux.Change{}, listServices) }()
	select {
	case <-blocked:
	case <-time.After(3 * time.Second):
		t.Fatal("no service list")
	}
	a := linux.UnitAction{Action: "stop", Name: "app.service"}
	if err := p.Tools(t.Context(), "n", 1, reviewService(t, p, "n", a), func(_ context.Context, c *Tools) error {
		return linux.ChangeService(c, a)
	}); err != nil {
		t.Fatal(err)
	}
	release()
	if err := result(t, done); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := p.Tools(t.Context(), "n", 1, linux.Change{}, func(_ context.Context, c *Tools) error {
			items, err := linux.Services(c)
			if err != nil || len(items) != 1 || items[0].Active != "inactive" {
				return linux.ErrFormat
			}
			return nil
		}); err != nil {
			t.Fatal("stale pre-write response", err)
		}
	}
	if lists.Load() != 2 {
		t.Fatal("wrong exec count", lists.Load())
	}
}

func TestCacheBoundsAndPrivateCopies(t *testing.T) {
	p, _, _ := testPool(t, func(_ string, in io.Reader, out, _ io.Writer) uint32 {
		raw, _ := io.ReadAll(in)
		name := strings.TrimSpace(string(raw))
		fmt.Fprintf(out, "Id=%s\nNames=%s\nLoadState=loaded\nActiveState=active\nFragmentPath=/%s\n", name, name, strings.Repeat("a", 48000))
		return 0
	})
	advance := budgetClock(p.limits)
	for i := range maxEntries + 3 {
		advance(time.Second)
		if err := p.Tools(t.Context(), "n", 1, linux.Change{}, func(ctx context.Context, c *Tools) error {
			_, err := linux.InspectService(c, fmt.Sprintf("app%d.service", i))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	p.mu.Lock()
	cache := &p.groups["n"].link.cache
	p.mu.Unlock()
	cache.mu.Lock()
	if len(cache.entries) == 0 || len(cache.entries) > maxEntries || cache.size > maxCachedBytes {
		t.Error("cache budget exceeded")
	}
	var key linux.Command
	var want string
	for k, e := range cache.entries {
		key, want = k, string(e.data)
		break
	}
	cache.mu.Unlock()
	for range 2 {
		if err := p.Tools(t.Context(), "n", 1, linux.Change{}, func(_ context.Context, c *Tools) error {
			raw, err := c.Run(key)
			if string(raw) != want {
				t.Error("caller mutated shared data")
			}
			clear(raw)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// Same host, credentials, command, payload and parser in each case. The
// loopback server simulates a reply, never executes a system command.
func BenchmarkToolPlane(b *testing.B) {
	for _, mode := range []string{"cold", "warm", "cached"} {
		b.Run(mode, func(b *testing.B) {
			p, _, node := testPool(b, func(_ string, in io.Reader, out, _ io.Writer) uint32 {
				io.Copy(io.Discard, in)
				io.WriteString(out, listResult)
				return 0
			})
			advance := budgetClock(p.limits)
			run := func() {
				advance(time.Second)
				if err := p.Tools(b.Context(), "n", 1, linux.Change{}, listServices); err != nil {
					b.Fatal(err)
				}
			}
			run()
			dials, calls := node.Connections.Load(), node.Execs.Load()
			for b.Loop() {
				switch mode {
				case "cold":
					p.Invalidate("n")
				case "warm":
					p.mu.Lock()
					p.groups["n"].link.cache.invalidate(false)
					p.mu.Unlock()
				}
				run()
			}
			b.ReportMetric(float64(node.Connections.Load()-dials)/float64(b.N), "dial/op")
			b.ReportMetric(float64(node.Execs.Load()-calls)/float64(b.N), "exec/op")
		})
	}
}

func TestSlowConsumerCannotExtendTTL(t *testing.T) {
	p, _, node := testPool(t, func(_ string, in io.Reader, out, _ io.Writer) uint32 {
		io.Copy(io.Discard, in)
		io.WriteString(out, listResult)
		return 0
	})
	err := p.Tools(t.Context(), "n", 1, linux.Change{}, func(ctx context.Context, c *Tools) error {
		if err := listServices(ctx, c); err != nil {
			return err
		}
		// The first tool is still holding the completed but unpublished read.
		c.link.cache.mu.Lock()
		c.pending.expires = time.Now().Add(-time.Second)
		c.link.cache.mu.Unlock()
		return p.Tools(ctx, "n", 1, linux.Change{}, listServices)
	})
	if err != nil || node.Execs.Load() != 2 {
		t.Fatal("coalesced an expired reply", err)
	}
	if err := p.Tools(t.Context(), "n", 1, linux.Change{}, listServices); err != nil || node.Execs.Load() != 2 {
		t.Fatal("old consumer evicted the new value", err)
	}
}
