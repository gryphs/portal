package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"portal/internal/vault"
)

func TestWalkAuditIsBoundedAndStable(t *testing.T) {
	db, _, _ := openDB(t)
	const count = 3*exportBatch + 1
	appendEvents := func(n int) {
		t.Helper()
		if err := db.Update(func(tx *Tx) error {
			for range n {
				if err := tx.appendEvent(actor, "host.test", "a", "ok", count+1); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	appendEvents(count)
	var seen uint64
	err := db.WalkAudit(t.Context(), func(e Event) error {
		seen++
		if seen != e.Seq {
			t.Fatalf("out of order or gap at %d: %d", seen, e.Seq)
		}
		if seen == 1 {
			appendEvents(5)
		} // concurrent activity, including eviction of copied records
		return nil
	})
	if err != nil || seen != count {
		t.Fatal(err, seen)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	seen = 0
	err = db.WalkAudit(ctx, func(Event) error {
		seen++
		if seen == 7 {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) || seen != 7 {
		t.Fatal("cancel", err, seen)
	}
	seen = 0
	err = db.WalkAudit(t.Context(), func(Event) error {
		seen++
		if seen == 1 {
			appendEvents(exportBatch + 5)
		}
		return nil
	})
	if !errors.Is(err, ErrOutsideWindow) || seen != exportBatch {
		t.Fatal("retention overtake", err, seen)
	}
	if err := db.Verify(); err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *Tx) error {
		e, err := Get[Event](tx, audit, sequence(count))
		if err != nil {
			return err
		}
		e.Result = "wrong"
		return tx.Put(audit, sequence(count), e)
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.WalkAudit(t.Context(), func(Event) error { return nil }); !errors.Is(err, ErrChain) {
		t.Fatal("invalid signature", err)
	}
}

func BenchmarkFullAudit(b *testing.B) {
	p := filepath.Join(b.TempDir(), "state", "audit.db")
	key := vault.RandomKey()
	if err := Init(p, key, nil); err != nil {
		b.Fatal(err)
	}
	db, err := Open(p, key)
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	for i := 0; i < RetainedEvents; i += 1000 {
		if err := db.Update(func(tx *Tx) error {
			for range min(1000, RetainedEvents-i) {
				if err := tx.Audit(actor, "terminal.open", "compute-01 · 192.0.2.44:22", "ok"); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			b.Fatal(err)
		}
	}
	b.Run("verify", func(b *testing.B) {
		for b.Loop() {
			if err := db.Verify(); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("stream", func(b *testing.B) {
		for b.Loop() {
			count := 0
			if err := db.WalkAudit(b.Context(), func(Event) error { count++; return nil }); err != nil || count != RetainedEvents {
				b.Fatal(count, err)
			}
		}
	})
	b.Run("page", func(b *testing.B) {
		for b.Loop() {
			if _, err := db.EventsContext(b.Context(), 0, 50, nil); err != nil {
				b.Fatal(err)
			}
		}
	})
}
