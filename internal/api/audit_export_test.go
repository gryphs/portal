package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"portal/internal/store"
)

func TestAuditExportReceiptAndFilters(t *testing.T) {
	c := fixture(t)
	c.login("admin", loginPassword)
	now := time.Now().UTC()
	const n = 1044
	err := c.server.cfg.DB.Update(func(tx *store.Tx) error {
		for i := range n {
			result := "ok"
			if i%2 == 0 {
				result = "failed"
			}
			if err := tx.Audit(store.Actor{Name: "actor"}, "demo.Update", "=2+2\n中文", result); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().UTC().Add(time.Second)
	filter := auditFilter{Text: "DEMO.update", Result: "failed", From: now.Format(time.RFC3339Nano), Until: until.Format(time.RFC3339Nano)}
	body := c.call("POST", "audit/export", filter, 200)
	parts := bytes.Split(bytes.TrimSuffix(body, []byte("\n")), []byte("\n"))
	if len(parts) != n/2+1 {
		t.Fatal(len(parts))
	}
	var receipt auditReceipt
	if err := json.Unmarshal(parts[len(parts)-1], &receipt); err != nil || !receipt.Complete || receipt.Count != n/2 {
		t.Fatal(err, receipt)
	}
	offset := len(body) - len(parts[len(parts)-1]) - 1
	sum := sha256.Sum256(body[:offset])
	if receipt.Size != offset || receipt.Digest != hex.EncodeToString(sum[:]) {
		t.Fatal("size or SHA-256 mismatch")
	}
	var prev uint64
	for i, b := range parts[:len(parts)-1] {
		var event store.Event
		if json.Unmarshal(b, &event) != nil || event.Seq <= prev || event.Target != "=2+2\n中文" || event.Result != "failed" || event.Name != "actor" {
			t.Fatal("invalid event", i)
		}
		prev = event.Seq
		if i == 0 && receipt.First != prev {
			t.Fatal("first")
		}
	}
	if prev != receipt.Last {
		t.Fatal("last")
	}
	filter.Text = "never-present"
	if b := c.call("POST", "audit/export", filter, 200); !bytes.Contains(b, []byte(`"count":0`)) {
		t.Fatal("empty result")
	}
	filter.From = filter.Until
	c.call("POST", "audit/export", filter, 400)
	c.call("GET", "audit?result=unknown", nil, 400)
	c.call("GET", "audit?from=bad", nil, 400)
	c.call("GET", "audit?from="+until.Format(time.RFC3339Nano), nil, 200)
	c.csrf = ""
	c.call("POST", "audit/export", auditFilter{}, 403)
}
