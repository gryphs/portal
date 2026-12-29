package api

import (
	"encoding/json"
	"errors"
	"strconv"

	"portal/internal/store"
)

func (s *Server) verifyAudit(q *request) (any, error) {
	var reference *store.Checkpoint
	target := ""
	if q.r.ContentLength != 0 {
		in, err := decode[struct {
			Checkpoint json.RawMessage `json:"checkpoint"`
		}](q)
		if err != nil {
			return nil, err
		}
		if in.Checkpoint != nil {
			var raw string
			if json.Unmarshal(in.Checkpoint, &raw) != nil {
				return nil, store.ErrCheckpoint
			}
			reference, err = store.ParseCheckpoint([]byte(raw))
			if err != nil {
				return nil, err
			}
			target = "#" + strconv.FormatUint(reference.Seq, 10)
		}
	}
	var report store.AuditReport
	err := s.exclusive("audit", func() error {
		var err error
		report, err = s.cfg.DB.Inspect(q.ctx(), reference)
		return err
	})
	if err != nil {
		// Don't append to an unverified chain. These outcomes mean our own
		// history authenticated successfully but the external evidence did not match.
		if errors.Is(err, store.ErrBehind) || errors.Is(err, store.ErrMismatch) || errors.Is(err, store.ErrOutsideWindow) {
			if auditErr := s.cfg.DB.Audit(q.actor(), "audit.verify", target, "failed"); auditErr != nil {
				return nil, auditErr
			}
		}
		return nil, err
	}
	return report, s.cfg.DB.Audit(q.actor(), "audit.verify", target, "ok")
}
