package api

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/pkg/sftp"

	"portal/internal/identity"
	"portal/internal/inventory"
	"portal/internal/linux"
	"portal/internal/remote"
	"portal/internal/store"
)

type relayRequest struct {
	Source         string `json:"source"`
	Version        string `json:"version"`
	Destination    string `json:"destination"`
	Target         string `json:"target"`
	TargetRevision uint64 `json:"targetRevision"`
}
type relayUpdate struct {
	Phase     string   `json:"phase"`
	Completed int64    `json:"completed"`
	Total     int64    `json:"total"`
	Digest    string   `json:"digest,omitempty"`
	Problem   *problem `json:"problem,omitempty"`
}

// Both revisions are checked before dialing and on the acquired leases.
// The destination is authorized before even revealing whether it exists.
// Both mutation locks are fail-fast, including reciprocal A→B/B→A requests.
func (s *Server) relay(q *request) (any, error) {
	in, err := decode[relayRequest](q)
	if err != nil {
		return nil, err
	}
	if !q.session.Profile.CanOperate(in.Target) {
		if err := s.cfg.DB.Audit(q.actor(), "access.denied", "file.relay", "denied"); err != nil {
			return nil, err
		}
		return nil, identity.ErrDenied
	}
	if in.Target == "" || in.Target == q.hostID() || !linux.ValidPath(in.Source) || !linux.ValidPath(in.Destination) || len(in.Version) != 64 {
		return nil, errInput
	}
	dest, err := s.nodes.Host(in.Target)
	if err != nil {
		return nil, err
	}
	if dest.Disabled {
		return nil, inventory.ErrDisabled
	}
	if dest.Revision != in.TargetRevision {
		return nil, store.ErrConflict
	}
	var last time.Time
	var phase, digest string
	send := func(v relayUpdate) error {
		if !q.sent {
			q.w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
			q.sent = true
		}
		if err := json.NewEncoder(q.w).Encode(v); err != nil {
			return err
		}
		return http.NewResponseController(q.w).Flush()
	}
	progress := func(step string, n, total int64) error {
		if err := q.ctx().Err(); err != nil {
			return err
		}
		if step == phase && n != total && time.Since(last) < 150*time.Millisecond {
			return nil
		}
		last, phase = time.Now(), step
		return send(relayUpdate{Phase: step, Completed: n, Total: total})
	}
	// Include both hosts even when the path is very long.
	shortPath := func(p string) string {
		r := []rune(p)
		if len(r) > 72 {
			return "…" + string(r[len(r)-71:])
		}
		return p
	}
	op := operation{action: "file.relay", mutation: true, dedicated: true, resource: shortPath(in.Source) + " → " + dest.Name + " [" + dest.ID + "] " + shortPath(in.Destination)}
	err = s.exclusive("mutation:"+in.Target, func() error {
		_, err := s.execute(q, op, func(ctx context.Context, src *remote.Connection, _ inventory.Host) (any, error) {
			return nil, s.nodes.Use(ctx, dest.ID, true, func(both context.Context, dst *remote.Connection) error {
				if dst.Revision != in.TargetRevision {
					return store.ErrConflict
				}
				return src.SFTP(linux.MaxTransfer+linux.ProtocolLimit, func(a *sftp.Client) error {
					return dst.SFTP(linux.MaxTransfer+linux.ProtocolLimit, func(b *sftp.Client) error {
						var err error
						digest, err = linux.Relay(both, a, b, in.Source, in.Destination, in.Version, progress)
						return err
					})
				})
			})
		})
		return err
	})
	// Keep normal JSON status codes for preflight errors. A stream is only
	// successful when publication and the audit result both completed.
	if err != nil {
		if !q.sent {
			return nil, err
		}
		p := describe(err)
		return nil, send(relayUpdate{Phase: "failed", Problem: &p})
	}
	return nil, send(relayUpdate{Phase: "done", Digest: digest})
}
