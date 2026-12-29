package api

import (
	"bytes"
	"encoding/json"
	"portal/internal/store"
	"strings"
	"testing"
)

func TestAuditCheckpointBoundary(t *testing.T) {
	c := fixture(t)
	c.login("admin", loginPassword)
	verify := func(v any, status int) []byte {
		return c.call("POST", "audit/verify", map[string]any{"checkpoint": v}, status)
	}
	decode := func(b []byte) store.AuditReport {
		var out store.AuditReport
		if err := json.Unmarshal(b, &out); err != nil || out.Checkpoint.Seq == 0 || out.Count == 0 {
			t.Fatal("missing verified head", err)
		}
		return out
	}
	report := decode(c.call("POST", "audit/verify", map[string]string{}, 200))
	point, _ := json.Marshal(report.Checkpoint)
	later := decode(verify(string(point), 200))
	if later.Checked != report.Checkpoint.Seq || later.Checkpoint.Seq <= later.Checked {
		t.Fatal(later)
	}
	for _, bad := range []any{nil, report.Checkpoint, "", "{}", strings.Repeat("x", 1025)} {
		verify(bad, 400)
	}
	invalid := report.Checkpoint
	invalid.Signature = strings.Repeat("f", 64)
	raw, _ := json.Marshal(invalid)
	if !bytes.Contains(verify(string(raw), 409), []byte("audit_mismatch")) {
		t.Fatal("wrong error")
	}
	invalid.Seq += 10000
	raw, _ = json.Marshal(invalid)
	if !bytes.Contains(verify(string(raw), 409), []byte("audit_behind")) {
		t.Fatal("wrong error")
	}
	if b := c.call("GET", "audit?result=failed", nil, 200); bytes.Contains(b, []byte(invalid.Signature)) || !bytes.Contains(b, []byte("audit.verify")) {
		t.Fatal("checkpoint leakage or missing audit")
	}
	c.csrf = ""
	verify(string(point), 403)
}
