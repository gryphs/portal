package monitor

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"portal/internal/identity"
	"portal/internal/inventory"
	"portal/internal/linux"
	"portal/internal/remote"
	"portal/internal/security"
	"portal/internal/store"
)

type probeSource struct {
	count    int
	calls    atomic.Int32
	canceled atomic.Int32
	wait     chan struct{}
	results  []error
}

func (s *probeSource) List(identity.Access) ([]inventory.Host, error) {
	var hosts []inventory.Host
	for i := range s.count {
		hosts = append(hosts, inventory.Host{ID: fmt.Sprint(i), Revision: 1})
	}
	return hosts, nil
}
func (s *probeSource) Collect(context.Context, string, uint64, *linux.Snapshot) (linux.Snapshot, error) {
	return linux.Snapshot{Point: linux.Point{At: time.Now()}}, nil
}

func (s *probeSource) ProbeSecurity(ctx context.Context, id string, rev uint64) (linux.ProbeSample, error) {
	n := s.calls.Add(1)
	if s.wait != nil {
		select {
		case <-ctx.Done():
			s.canceled.Add(1)
			return linux.ProbeSample{}, ctx.Err()
		case <-s.wait:
		}
	}
	if int(n) <= len(s.results) && s.results[n-1] != nil {
		return linux.ProbeSample{}, s.results[n-1]
	}
	return linux.ProbeSample{Accounts: linux.Evidence[linux.LocalUser]{Status: linux.Complete, Items: []linux.LocalUser{{Name: "extra"}}}}, nil
}

func startTestMonitor(t *testing.T, s *probeSource) *Monitor {
	t.Helper()
	m, err := Start(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	return m
}

func TestSecurityClockAndHistory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &probeSource{count: 1, results: []error{nil, nil, remote.ErrTimeout}}
		m := startTestMonitor(t, s)
		defer m.Close()
		first, err := m.Security("0", 1)
		if err != nil || len(first.History) != 1 || first.Checking || first.Latest == nil || first.Latest.High != 1 || first.Stale {
			t.Fatal("no automatic probe", first, err)
		}
		time.Sleep(security.Interval - time.Second)
		synctest.Wait()
		if s.calls.Load() != 1 {
			t.Fatal("ran before interval")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if s.calls.Load() != 2 {
			t.Fatal("no periodic check without a browser")
		}
		time.Sleep(security.Interval)
		synctest.Wait()
		stale, err := m.Security("0", 1)
		if err != nil || !stale.Stale || stale.Latest == nil || stale.Latest.High != 1 || stale.Reason != "timeout" || stale.History[2].Level != security.Unknown {
			t.Fatal(stale, err)
		}
		time.Sleep((probeHistory + 1) * security.Interval)
		synctest.Wait()
		end, err := m.Security("0", 1)
		if err != nil || end.Stale || len(end.History) != probeHistory || end.Reason != "" || len(first.History) != 1 ||
			!first.History[0].At.Before(end.History[0].At) || first.Latest.At == end.Latest.At {
			t.Fatal("retention", end, err)
		}
	})
}

func TestSecurityCoalesceLimitsAndRevocation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &probeSource{count: 1, wait: make(chan struct{}, 2)}
		m := startTestMonitor(t, s)
		defer m.Close()
		initial, _ := m.Security("0", 1)
		if !initial.Checking || initial.Latest != nil {
			t.Fatal(initial)
		}
		for range 10 {
			go func() {
				state, err := m.ProbeNow(t.Context(), "0", 1)
				if err != nil || state.Latest == nil {
					t.Error(state, err)
				}
			}()
		}
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := m.ProbeNow(ctx, "0", 1); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		s.wait <- struct{}{}
		s.wait <- struct{}{}
		synctest.Wait()
		if s.calls.Load() != 1 || s.canceled.Load() != 0 {
			t.Fatal("requests multiplied work or canceled a shared probe")
		}
		if _, err := m.ProbeNow(t.Context(), "0", 0); !errors.Is(err, store.ErrConflict) {
			t.Fatal(err)
		}
		if _, err := m.ProbeNow(t.Context(), "0", 1); err != nil {
			t.Fatal(err)
		}
		if _, err := m.ProbeNow(t.Context(), "0", 1); !errors.Is(err, remote.ErrRateLimited) {
			t.Fatal("bypassed cooldown", err)
		}
		time.Sleep(manualCooldown)
		got := make(chan error, 1)
		go func() {
			_, err := m.ProbeNow(t.Context(), "0", 1)
			got <- err
		}()
		synctest.Wait()
		m.Upsert(inventory.Host{ID: "0", Revision: 2, Details: inventory.Details{Disabled: true}})
		synctest.Wait()
		if err := <-got; !errors.Is(err, store.ErrConflict) || s.canceled.Load() != 1 {
			t.Fatal("old work survived", err)
		}
		if _, err := m.Security("0", 2); !errors.Is(err, inventory.ErrDisabled) {
			t.Fatal(err)
		}
		if _, err := m.ProbeNow(t.Context(), "0", 2); !errors.Is(err, inventory.ErrDisabled) {
			t.Fatal(err)
		}
		time.Sleep(3 * security.Interval)
		if s.calls.Load() != 3 {
			t.Fatal("ran disabled probe")
		}
		m.Upsert(inventory.Host{ID: "0", Revision: 3})
		synctest.Wait()
		state, err := m.Security("0", 3)
		if err != nil || !state.Checking || state.Latest != nil || len(state.History) != 0 {
			t.Fatal("probe crossed revision", state)
		}
		m.Delete("0")
		synctest.Wait()
		if _, err := m.Security("0", 3); !errors.Is(err, store.ErrNotFound) || s.canceled.Load() != 2 {
			t.Fatal("deletion", err)
		}
	})
}

func TestSecurityWorkerLimitAndShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &probeSource{count: maxProbes + 4, wait: make(chan struct{})}
		m := startTestMonitor(t, s)
		if s.calls.Load() != maxProbes {
			t.Fatal("unbounded probes", s.calls.Load())
		}
		m.Close()
		if s.canceled.Load() != maxProbes {
			t.Fatal("workers survived shutdown")
		}
	})
}

func TestSecurityBlocksAndDefers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &probeSource{count: 1, results: []error{&remote.RateLimitError{RetryAfter: 10 * time.Second}, remote.ErrKey}}
		m := startTestMonitor(t, s)
		defer m.Close()
		state, _ := m.Security("0", 1)
		if state.Reason != "busy" || len(state.History) != 0 || state.Latest != nil || m.State("0").Status != "online" {
			t.Fatal(state)
		}
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if m.State("0").Status != "blocked" {
			t.Fatal("did not stop after host key change")
		}
		if _, err := m.ProbeNow(t.Context(), "0", 1); !errors.Is(err, remote.ErrKey) {
			t.Fatal(err)
		}
		time.Sleep(3 * security.Interval)
		if s.calls.Load() != 2 {
			t.Fatal("retried a blocked host")
		}
	})
}

func TestProbeFleetAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &probeSource{count: probesPerSecond * 3}
		m := startTestMonitor(t, s)
		defer m.Close()
		if n := s.calls.Load(); n < maxProbes || n > probesPerSecond {
			t.Fatal("automatic security startup burst", n)
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if n := s.calls.Load(); n != int32(s.count) {
			t.Fatal("queued hosts were not inspected", n)
		}
	})
}

type slowMetricSource struct {
	probeSource
	metrics atomic.Int32
	release chan struct{}
}

func (s *slowMetricSource) Collect(ctx context.Context, id string, rev uint64, prev *linux.Snapshot) (linux.Snapshot, error) {
	if s.metrics.Add(1) == 2 {
		select {
		case <-s.release:
		case <-ctx.Done():
			return linux.Snapshot{}, ctx.Err()
		}
	}
	return s.probeSource.Collect(ctx, id, rev, prev)
}

func TestOlderMetricCannotUndoSecurityBlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &slowMetricSource{probeSource: probeSource{count: 1, results: []error{nil, remote.ErrKey}}, release: make(chan struct{})}
		m, err := Start(t.Context(), s)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		synctest.Wait()
		time.Sleep(remote.SamplePeriod)
		refresh := make(chan State, 1)
		go func() {
			state, err := m.Refresh(t.Context(), "0")
			if err != nil {
				t.Error(err)
			}
			refresh <- state
		}()
		synctest.Wait()
		if !m.State("0").Checking {
			t.Fatal("expected an in-flight metric")
		}
		if _, err := m.ProbeNow(t.Context(), "0", 1); !errors.Is(err, remote.ErrKey) {
			t.Fatal(err)
		}
		close(s.release)
		if state := <-refresh; state.Status != "blocked" || state.Reason != "host_key" || state.Checking {
			t.Fatal("older metric overwrote identity block", state)
		}
		time.Sleep(2 * security.Interval)
		synctest.Wait()
		if s.metrics.Load() != 2 || s.calls.Load() != 2 {
			t.Fatal("unexpected automatic retry")
		}
		if state, err := m.Refresh(t.Context(), "0"); err != nil || state.Status != "online" {
			t.Fatal(state, err)
		}
		synctest.Wait()
		status, err := m.Security("0", 1)
		if err != nil || status.Reason != "" || status.Stale || s.calls.Load() != 3 {
			t.Fatal("explicit recovery did not recheck security", status, err)
		}
	})
}
