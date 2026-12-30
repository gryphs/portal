package api

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"portal/internal/remote"
	"portal/internal/store"
)

const maxAuditBytes = 128 << 20

type auditFilter struct {
	Text   string `json:"q"`
	Result string `json:"result"`
	From   string `json:"from"`
	Until  string `json:"until"`
}

func (f auditFilter) match() (func(store.Event) bool, error) {
	text := strings.ToLower(strings.TrimSpace(f.Text))
	if len(text) > 200 {
		return nil, errInput
	}
	switch f.Result {
	case "", "started", "ok", "denied", "failed", "uncertain", "partial":
	default:
		return nil, errInput
	}
	var from, until time.Time
	for _, v := range []struct {
		s string
		t *time.Time
	}{{f.From, &from}, {f.Until, &until}} {
		if v.s != "" {
			parsed, err := time.Parse(time.RFC3339, v.s)
			if err != nil || parsed.IsZero() {
				return nil, errInput
			}
			*v.t = parsed
		}
	}
	if !until.IsZero() && !from.Before(until) {
		return nil, errInput
	}
	return func(e store.Event) bool {
		if f.Result != "" && e.Result != f.Result {
			return false
		}
		if e.At.Before(from) || !until.IsZero() && !e.At.Before(until) {
			return false
		}
		return text == "" || strings.Contains(strings.ToLower(e.Name+" "+e.IP+" "+e.Action+" "+e.Target), text)
	}, nil
}

type auditReceipt struct {
	Complete bool     `json:"complete"`
	Count    int      `json:"count"`
	Size     int      `json:"size"`
	First    uint64   `json:"first"`
	Last     uint64   `json:"last"`
	Digest   string   `json:"digest"`
	Problem  *problem `json:"problem,omitempty"`
}

// JSON lines are not a spreadsheet. Preserve timestamps and authenticated
// fields verbatim. The browser only offers the file after the final receipt
// and digest verify. A truncated 200 response cannot be mistaken for success.
func (s *Server) exportAudit(q *request) (any, error) {
	input, err := decode[auditFilter](q)
	if err != nil {
		return nil, err
	}
	match, err := input.match()
	if err != nil {
		return nil, err
	}
	err = s.exclusive("audit", func() error {
		db := s.cfg.DB
		if err := db.Audit(q.actor(), "audit.export", "", "started"); err != nil {
			return err
		}
		digest := sha256.New()
		buf := bufio.NewWriterSize(q.w, 32<<10)
		r := auditReceipt{}
		begin := func() {
			if !q.sent {
				q.w.Header().Set("Content-Type", "application/x-ndjson")
				q.w.Header().Set("Content-Disposition", `attachment; filename="portal-audit.jsonl"`)
				q.sent = true
			}
		}
		err := db.WalkAudit(q.ctx(), func(e store.Event) error {
			if !match(e) {
				return nil
			}
			line, err := json.Marshal(e)
			if err != nil {
				return err
			}
			line = append(line, '\n')
			if len(line) > maxAuditBytes-r.Size {
				return remote.ErrLimit
			}
			begin()
			if _, err := buf.Write(line); err != nil {
				return err
			}
			digest.Write(line)
			if r.Count == 0 {
				r.First = e.Seq
			}
			r.Count++
			r.Last = e.Seq
			r.Size += len(line)
			return nil
		})
		if err == nil {
			err = buf.Flush()
		}
		if err == nil {
			err = q.ctx().Err()
		}
		if err == nil {
			target := fmt.Sprintf("%d events", r.Count)
			if r.Count > 0 {
				target += fmt.Sprintf(" #%d-%d", r.First, r.Last)
			}
			err = db.Audit(q.actor(), "audit.export", target, "ok")
		} else if !errors.Is(err, store.ErrChain) {
			_ = db.Audit(q.actor(), "audit.export", "", "failed")
		}
		if err != nil {
			if !q.sent {
				return err
			}
			// A stream without a valid receipt is rejected by the client.
			p := describe(err)
			if errors.Is(err, store.ErrOutsideWindow) {
				p.Message = "导出期间超过审计保留范围，请重新导出"
			}
			r.Problem = &p
		} else {
			r.Digest = hex.EncodeToString(digest.Sum(nil))
			r.Complete = true
		}
		begin()
		if err := json.NewEncoder(buf).Encode(r); err != nil {
			return err
		}
		return buf.Flush()
	})
	return nil, err
}
