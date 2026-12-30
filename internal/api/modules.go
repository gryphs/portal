package api

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"portal/internal/identity"
	"portal/internal/inventory"
	"portal/internal/linux"
	"portal/internal/remote"
	"portal/internal/store"
)

// A relay binds the source grant (both paths and source version) to the
// destination host and revision. Audit labels never establish authority.
type writeScope struct {
	grant               linux.Change
	destination         string
	destinationRevision uint64
}

func (scope writeScope) valid() bool {
	if scope.grant.Action == "file.relay" {
		return scope.grant.Access() == linux.Read && scope.destination != "" && scope.destinationRevision != 0
	}
	return scope.grant.Access() == linux.Write && scope.destination == "" && scope.destinationRevision == 0
}

type operation struct {
	access   linux.Access
	action   string
	resource string
	writeScope
}

func mutation(c linux.Change) operation {
	return operation{access: linux.Write, action: c.Action, resource: c.Resource, writeScope: writeScope{grant: c}}
}

type work func(context.Context, *remote.Tools, inventory.Host) (any, error)

func (s *Server) toolHost(q *request, requireRevision bool) (inventory.Host, error) {
	if q.hostID() == "" || q.toolHost != q.hostID() {
		return inventory.Host{}, identity.ErrDenied
	}
	h, err := s.nodes.Host(q.toolHost)
	if err != nil {
		return inventory.Host{}, err
	}
	if h.Disabled {
		return inventory.Host{}, inventory.ErrDisabled
	}
	revs := q.r.Header.Values("X-Portal-Revision")
	if (requireRevision || len(revs) > 0) && (len(revs) != 1 || revs[0] != strconv.FormatUint(h.Revision, 10)) {
		return inventory.Host{}, store.ErrConflict
	}
	return h, nil
}

func writeResult(err error, started bool) error {
	if started && (errors.Is(err, remote.ErrConnect) || errors.Is(err, remote.ErrTimeout) || errors.Is(err, remote.ErrLimit) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, linux.ErrTimeout)) {
		return linux.ErrUncertain
	}
	return err
}

func auditOutcome(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, linux.ErrUncertain):
		return "uncertain"
	case errors.Is(err, linux.ErrPartial):
		return "partial"
	default:
		return "failed"
	}
}

// execute checks the node revision again on the leased SSH connection.
// A stale tab must never apply a change to an edited destination.
func (s *Server) execute(q *request, op operation, run work) (any, error) {
	id := q.hostID()
	writing := op.access == linux.Write
	if op.access != q.toolAccess {
		return nil, identity.ErrDenied
	}
	switch op.access {
	case linux.Read:
		if op.writeScope != (writeScope{}) {
			return nil, identity.ErrDenied
		}
	case linux.Write:
		if !op.valid() || op.action != op.grant.Action || op.resource == "" {
			return nil, identity.ErrDenied
		}
	default:
		return nil, identity.ErrDenied
	}
	h, err := s.toolHost(q, writing)
	if err != nil {
		return nil, err
	}
	grant := op.grant
	if writing {
		grant, err = s.approvals.consume(q.r.Header.Values("X-Portal-Confirmation"), q.reviewer(h), op.writeScope)
		if err != nil {
			if auditErr := s.cfg.DB.Audit(q.actor(), "access.denied", h.ID+" · "+op.action, "denied"); auditErr != nil {
				return nil, auditErr
			}
			return nil, err
		}
	}
	var value any
	call := func() error {
		target := h.Name + " · " + h.Network()
		if op.resource != "" {
			r := []rune(op.resource)
			target += " · " + string(r[:min(len(r), 240)])
		}
		if op.action != "" {
			if err := s.cfg.DB.Audit(q.actor(), op.action, target, "started"); err != nil {
				return err
			}
		}
		var started bool
		err := s.nodes.Tools(q.ctx(), id, h.Revision, grant, func(ctx context.Context, c *remote.Tools) error {
			var err error
			value, err = run(ctx, c, h)
			started = c.WriteStarted()
			return err
		})
		if writing {
			err = writeResult(err, started)
		}
		if op.action != "" {
			if auditErr := s.cfg.DB.Audit(q.actor(), op.action, target, auditOutcome(err)); auditErr != nil {
				if writing && started {
					return linux.ErrUncertain
				}
				return auditErr
			}
		}
		return err
	}
	switch {
	case writing:
		err = s.exclusive("mutation:"+id, call)
	case strings.HasPrefix(op.action, "disk."):
		err = s.exclusive("scan:"+id, call)
	default:
		err = call()
	}
	return value, err
}

func (s *Server) modules() {
	const base = "/api/hosts/{host}/"
	s.route("POST "+base+"files/upload/preview", hostTool, false, short, s.previewUpload)
	s.route("GET "+base+"services", hostTool, false, 25*time.Second, func(q *request) (any, error) {
		return s.execute(q, operation{access: linux.Read}, func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return linux.Services(c)
		})
	})
	s.route("GET "+base+"services/detail", hostTool, false, 15*time.Second, func(q *request) (any, error) {
		v := q.r.URL.Query()
		if len(v) != 1 || len(v["name"]) != 1 {
			return nil, errInput
		}
		return s.execute(q, operation{access: linux.Read}, func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return linux.InspectService(c, v.Get("name"))
		})
	})
	// Bound the whole request while leaving time for a connection and
	// the declared reads in addition to each script's own timeout.
	s.changeRoute("POST "+base+"services", 125*time.Second, func(q *request) (any, error) {
		a, err := decode[linux.UnitAction](q)
		if err != nil {
			return nil, err
		}
		if err := a.Validate(); err != nil {
			return nil, err
		}
		if q.preview {
			return s.previewChange(q, a.Change(), servicePreview(a))
		}
		return s.execute(q, mutation(a.Change()), func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return nil, linux.ChangeService(c, a)
		})
	})
	s.route("GET "+base+"processes", hostTool, false, 20*time.Second, func(q *request) (any, error) {
		return s.execute(q, operation{access: linux.Read}, func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return linux.Processes(c)
		})
	})
	s.route("GET "+base+"processes/detail", hostTool, false, 15*time.Second, func(q *request) (any, error) {
		v := q.r.URL.Query()
		if len(v["pid"]) != 1 || len(v["version"]) > 1 || len(v) != 1+len(v["version"]) {
			return nil, errInput
		}
		return s.execute(q, operation{access: linux.Read}, func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return linux.InspectProcess(c, v.Get("pid"), v.Get("version"))
		})
	})
	s.route("GET "+base+"logs", hostTool, false, 30*time.Second, func(q *request) (any, error) {
		v := q.r.URL.Query()
		limit, err := strconv.Atoi(v.Get("limit"))
		if err != nil {
			return nil, errInput
		}
		priority, err := strconv.Atoi(v.Get("priority"))
		if err != nil {
			return nil, errInput
		}
		args := linux.LogQuery{Source: v.Get("source"), Window: v.Get("window"), Unit: v.Get("unit"), Limit: limit, Priority: priority}
		return s.execute(q, operation{access: linux.Read, action: "logs.read"}, func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return linux.Logs(c, args)
		})
	})
	s.route("GET "+base+"security", hostTool, false, 25*time.Second, func(q *request) (any, error) {
		return s.execute(q, operation{access: linux.Read}, func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return linux.Security(c)
		})
	})
	s.route("GET "+base+"security/probe", hostTool, false, short, s.securityProbe)
	s.route("POST "+base+"security/probe", hostTool, false, 30*time.Second, s.securityProbe)
	s.changeRoute("POST "+base+"security/jail", 65*time.Second, func(q *request) (any, error) {
		a, err := decode[linux.JailChange](q)
		if err != nil {
			return nil, err
		}
		if err := a.Validate(); err != nil {
			return nil, err
		}
		if q.preview {
			return s.previewChange(q, a.Change(q.ip), jailPreview(a, q.ip))
		}
		return s.execute(q, mutation(a.Change(q.ip)), func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return nil, linux.ChangeJail(c, a, q.ip)
		})
	})
	s.route("GET "+base+"firewall", hostTool, false, 25*time.Second, func(q *request) (any, error) {
		return s.execute(q, operation{access: linux.Read}, func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return linux.Firewall(c)
		})
	})
	s.changeRoute("POST "+base+"firewall", 100*time.Second, func(q *request) (any, error) {
		a, err := decode[linux.FirewallChange](q)
		if err != nil {
			return nil, err
		}
		if err := a.Validate(0); err != nil {
			return nil, err
		}
		if q.preview {
			return s.previewChange(q, a.Change(), firewallPreview(a))
		}
		return s.execute(q, mutation(a.Change()), func(_ context.Context, c *remote.Tools, h inventory.Host) (any, error) {
			return nil, linux.ChangeFirewall(c, a, h.Port)
		})
	})
	s.route("POST "+base+"disk", hostTool, false, 75*time.Second, func(q *request) (any, error) {
		a, err := decode[struct {
			Path   string `json:"path"`
			Kind   string `json:"kind"`
			MinMiB int    `json:"minMiB"`
		}](q)
		if err != nil {
			return nil, err
		}
		if !linux.ValidPath(a.Path) || a.Kind != "usage" && a.Kind != "large" {
			return nil, errInput
		}
		return s.execute(q, operation{access: linux.Read, action: "disk." + a.Kind, resource: a.Path}, func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			if a.Kind == "usage" {
				return linux.DiskUsage(c, a.Path)
			}
			return linux.LargeFiles(c, a.Path, a.MinMiB)
		})
	})
	s.route("GET "+base+"files", hostTool, false, 30*time.Second, func(q *request) (any, error) {
		p := q.r.URL.Query().Get("path")
		return s.files(q, p, operation{access: linux.Read}, func(c *remote.Tools) (any, error) {
			return c.Directory(p)
		})
	})
	s.route("GET "+base+"files/text", hostTool, false, 30*time.Second, func(q *request) (any, error) {
		p := q.r.URL.Query().Get("path")
		return s.files(q, p, operation{access: linux.Read, action: "file.read"}, func(c *remote.Tools) (any, error) {
			file, err := c.ReadText(p)
			if version := q.r.URL.Query().Get("version"); err == nil && version != "" && file.Version != version {
				return nil, linux.ErrChanged
			}
			return file, err
		})
	})
	s.changeRoute("POST "+base+"files", 40*time.Second, func(q *request) (any, error) {
		a, err := decode[linux.FileChange](q)
		if err != nil {
			return nil, err
		}
		if err := a.Validate(); err != nil {
			return nil, err
		}
		if q.preview {
			return s.previewChange(q, a.Change(), filePreview(a))
		}
		return s.execute(q, mutation(a.Change()), func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return nil, c.ChangeFile(a)
		})
	})
	s.changeRoute("POST "+base+"files/relay", 15*time.Minute, s.relay)
	s.route("POST "+base+"files/upload", hostWrite, false, 10*time.Minute, s.upload)
	s.route("GET "+base+"files/checksum", hostTool, false, 10*time.Minute, s.checksum)
	s.route("GET "+base+"files/download", hostTool, false, 10*time.Minute, s.download)
}

func (s *Server) files(q *request, path string, op operation, fn func(*remote.Tools) (any, error)) (any, error) {
	if !linux.ValidPath(path) {
		return nil, errInput
	}
	op.resource = path
	return s.execute(q, op, func(ctx context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
		switch op.action {
		case "file.upload":
			defer interruptStream(ctx, http.NewResponseController(q.w).SetReadDeadline)()
		case "file.download":
			defer interruptStream(ctx, http.NewResponseController(q.w).SetWriteDeadline)()
		}
		return fn(c)
	})
}

// Interrupt stalled HTTP I/O when a login, node or SSH link goes away.
// The handler must join any running callback before its ResponseWriter
// can be reused. No deadline is changed on ordinary completion.
func interruptStream(ctx context.Context, deadline func(time.Time) error) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		_ = deadline(time.Now())
	})
	return func() {
		if !stop() {
			<-done
		}
	}
}

func (s *Server) upload(q *request) (any, error) {
	params := q.r.URL.Query()
	if len(params) != 1 || len(params["path"]) != 1 {
		return nil, errInput
	}
	p := params.Get("path")
	if err := (linux.FileChange{Action: "create", Path: p}).Validate(); err != nil {
		return nil, err
	}
	if q.r.ContentLength < 0 || q.r.ContentLength > linux.MaxTransfer {
		return nil, linux.ErrTooLarge
	}
	if q.r.Header.Get("Content-Type") != "application/octet-stream" {
		return nil, errInput
	}
	values := q.r.Header.Values("X-Portal-SHA256")
	expected := q.r.Header.Get("X-Portal-SHA256")
	if len(values) != 1 || !linux.IsSHA256(expected) {
		return nil, errInput
	}
	var sum string
	grant := linux.UploadChange(p, q.r.ContentLength, expected)
	_, err := s.files(q, p, mutation(grant), func(c *remote.Tools) (any, error) {
		var err error
		sum, err = c.Upload(p, q.r.Body, q.r.ContentLength, expected)
		return nil, err
	})
	if err == nil {
		q.w.Header().Set("X-Portal-SHA256", sum)
	}
	return nil, err
}

func (s *Server) checksum(q *request) (any, error) {
	p, version := q.r.URL.Query().Get("path"), q.r.URL.Query().Get("version")
	if !linux.IsSHA256(version) {
		return nil, errInput
	}
	return s.files(q, p, operation{access: linux.Read, action: "file.checksum"}, func(c *remote.Tools) (any, error) {
		return c.Checksum(p, version)
	})
}

func (s *Server) download(q *request) (any, error) {
	p := q.r.URL.Query().Get("path")
	return s.files(q, p, operation{access: linux.Read, action: "file.download"}, func(c *remote.Tools) (any, error) {
		return nil, c.Download(p, func(info linux.FileInfo, r io.Reader) error {
			if version := q.r.URL.Query().Get("version"); version != "" && info.Version != version {
				return linux.ErrChanged
			}
			q.w.Header().Set("Content-Type", "application/octet-stream")
			q.w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
			q.w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": info.Name}))
			q.w.Header().Set("Content-Length", strconv.FormatInt(info.Size, 10))
			q.sent = true
			q.w.WriteHeader(http.StatusOK)
			n, err := io.Copy(q.w, r)
			if err == nil && n != info.Size {
				err = errors.New("short download")
			}
			return err
		})
	})
}
