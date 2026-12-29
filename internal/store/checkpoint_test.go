package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckpointRoundtripAndRollback(t *testing.T) {
	db, key, _ := openDB(t)
	ctx := t.Context()
	if err := db.Audit(actor, "user.login", "a", "ok"); err != nil {
		t.Fatal(err)
	}
	before, err := db.Inspect(ctx, nil)
	if err != nil || before.Count != 1 || before.First != 1 || before.Checked != 0 {
		t.Fatal(err, before)
	}
	raw, err := json.MarshalIndent(before.Checkpoint, "", "  ")
	if err != nil || bytes.Contains(raw, []byte("user.login")) || bytes.Contains(raw, []byte(actor.IP)) {
		t.Fatal(err)
	}
	point, err := ParseCheckpoint(raw)
	if err != nil || *point != before.Checkpoint {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		append(bytes.Clone(raw), '!'), []byte("null"), []byte("{}"), bytes.Replace(raw, []byte("1,"), []byte("0,"), 1),
		bytes.Replace(raw, []byte("{"), []byte(`{"seq":2,`), 1),
		bytes.Replace(raw, []byte("{"), []byte(`{"other":"x",`), 1),
		bytes.Replace(raw, []byte("portal.audit.v1"), []byte("portal.audit.v2"), 1),
		bytes.Replace(raw, []byte(point.Signature), []byte("other"), 1),
		append(bytes.Repeat([]byte(" "), MaxCheckpointBytes), raw...),
	} {
		if _, err := ParseCheckpoint(bad); !errors.Is(err, ErrCheckpoint) {
			t.Fatalf("invalid checkpoint accepted %s", bad)
		}
	}

	p := filepath.Join(t.TempDir(), "earlier.db")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Snapshot(f); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.Audit(actor, "user.login", "b", "ok"); err != nil {
		t.Fatal(err)
	}
	after, err := db.Inspect(ctx, point)
	if err != nil || after.Checked != 1 || after.Count != 2 || after.Checkpoint.Seq != 2 {
		t.Fatal(err, after)
	}
	older, err := Open(p, key)
	if err != nil {
		t.Fatal(err)
	}
	defer older.Close()
	if err := older.Verify(); err != nil {
		t.Fatal(err)
	}
	if _, err := older.Inspect(ctx, &after.Checkpoint); !errors.Is(err, ErrBehind) {
		t.Fatal("rollback undetected", err)
	}
	if err := older.Audit(actor, "user.change", "different", "ok"); err != nil {
		t.Fatal(err)
	}
	if _, err := older.Inspect(ctx, &after.Checkpoint); !errors.Is(err, ErrMismatch) {
		t.Fatal("fork undetected", err)
	}
	if _, err := older.Inspect(ctx, point); err != nil {
		t.Fatal("shared history rejected", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := db.Inspect(canceled, point); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := db.EventsContext(canceled, 0, 10, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestCheckpointRetentionAnchor(t *testing.T) {
	db, _, _ := openDB(t)
	appendOne := func() {
		if err := db.Update(func(tx *Tx) error { return tx.appendEvent(actor, "test", "target", "ok", 2) }); err != nil {
			t.Fatal(err)
		}
	}
	appendOne()
	report, err := db.Inspect(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	appendOne()
	appendOne()
	atAnchor, err := db.Inspect(t.Context(), &report.Checkpoint)
	if err != nil || atAnchor.First != 2 || atAnchor.Count != 2 || atAnchor.Checked != 1 {
		t.Fatal(err, atAnchor)
	}
	appendOne()
	if _, err := db.Inspect(t.Context(), &report.Checkpoint); !errors.Is(err, ErrOutsideWindow) {
		t.Fatal(err)
	}
}
