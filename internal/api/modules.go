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

type operation struct {
	action   string
	resource string
	mutation bool
}

func mutation(c linux.Change) operation {
	return operation{action: c.Action, resource: c.Resource, mutation: true}
}

type work func(context.Context, *remote.Tools, inventory.Host) (any, error)

// execute checks the node revision again on the leased SSH connection.
// A stale tab must never apply a change to an edited destination.
func (s *Server) execute(q *request, op operation, run work) (any, error) {
	id := q.hostID()
	// A mistakenly registered handler cannot upgrade a read-only route,
	// an unverified POST, or a request for a different node to a write.
	if id == "" || q.toolHost != id || op.mutation && (!q.toolWrite || op.action == "" || op.resource == "") {
		return nil, identity.ErrDenied
	}
	if op.mutation && !q.session.Fresh(time.Now()) {
		return nil, identity.ErrProof
	}
	h, err := s.nodes.Host(id)
	if err != nil {
		return nil, err
	}
	if h.Disabled {
		return nil, inventory.ErrDisabled
	}
	if rev := q.r.Header.Get("X-Portal-Revision"); (op.mutation || rev != "") && rev != strconv.FormatUint(h.Revision, 10) {
		return nil, store.ErrConflict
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
		var grant linux.Change
		if op.mutation {
			grant = linux.Change{Action: op.action, Resource: op.resource}
		}
		err := s.nodes.Tools(q.ctx(), id, h.Revision, grant, func(ctx context.Context, c *remote.Tools) error {
			var err error
			value, err = run(ctx, c, h)
			return err
		})
		if op.action != "" {
			result := "ok"
			if err != nil {
				result = "failed"
			}
			if auditErr := s.cfg.DB.Audit(q.actor(), op.action, target, result); auditErr != nil {
				if op.mutation && err == nil {
					return linux.ErrPartial
				}
				return auditErr
			}
		}
		return err
	}
	switch {
	case op.mutation:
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
	s.route("GET "+base+"services", hostOperate, false, 25*time.Second, func(q *request) (any, error) {
		return s.execute(q, operation{}, func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return linux.Services(c)
		})
	})
	s.route("GET "+base+"services/detail", hostOperate, false, 15*time.Second, func(q *request) (any, error) {
		v := q.r.URL.Query()
		if len(v) != 1 || len(v["name"]) != 1 {
			return nil, errInput
		}
		return s.execute(q, operation{}, func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return linux.InspectService(c, v.Get("name"))
		})
	})
	s.route("POST "+base+"services", hostOperate, true, 90*time.Second, func(q *request) (any, error) {
		a, err := decode[linux.UnitAction](q)
		if err != nil {
			return nil, err
		}
		if err := a.Validate(); err != nil {
			return nil, err
		}
		return s.execute(q, mutation(a.Change()), func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return nil, linux.ChangeService(c, a)
		})
	})
	s.route("GET "+base+"processes", hostOperate, false, 20*time.Second, func(q *request) (any, error) {
		return s.execute(q, operation{}, func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return linux.Processes(c)
		})
	})
	s.route("GET "+base+"processes/detail", hostOperate, false, 15*time.Second, func(q *request) (any, error) {
		v := q.r.URL.Query()
		if len(v["pid"]) != 1 || len(v["version"]) > 1 || len(v) != 1+len(v["version"]) {
			return nil, errInput
		}
		return s.execute(q, operation{}, func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return linux.InspectProcess(c, v.Get("pid"), v.Get("version"))
		})
	})
	s.route("GET "+base+"logs", hostOperate, false, 30*time.Second, func(q *request) (any, error) {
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
		return s.execute(q, operation{action: "logs.read"}, func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return linux.Logs(c, args)
		})
	})
	s.route("GET "+base+"security", hostOperate, false, 25*time.Second, func(q *request) (any, error) {
		return s.execute(q, operation{}, func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return linux.Security(c)
		})
	})
	s.route("POST "+base+"security/jail", hostOperate, true, 30*time.Second, func(q *request) (any, error) {
		a, err := decode[linux.JailChange](q)
		if err != nil {
			return nil, err
		}
		if err := a.Validate(); err != nil {
			return nil, err
		}
		return s.execute(q, mutation(a.Change()), func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return nil, linux.ChangeJail(c, a, q.ip)
		})
	})
	s.route("GET "+base+"firewall", hostOperate, false, 25*time.Second, func(q *request) (any, error) {
		return s.execute(q, operation{}, func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return linux.Firewall(c)
		})
	})
	s.route("POST "+base+"firewall", hostOperate, true, 40*time.Second, func(q *request) (any, error) {
		a, err := decode[linux.FirewallChange](q)
		if err != nil {
			return nil, err
		}
		if err := a.Validate(0); err != nil {
			return nil, err
		}
		return s.execute(q, mutation(a.Change()), func(_ context.Context, c *remote.Tools, h inventory.Host) (any, error) {
			return nil, linux.ChangeFirewall(c, a, h.Port)
		})
	})
	s.route("POST "+base+"disk", hostOperate, false, 75*time.Second, func(q *request) (any, error) {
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
		return s.execute(q, operation{action: "disk." + a.Kind, resource: a.Path}, func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			if a.Kind == "usage" {
				return linux.DiskUsage(c, a.Path)
			}
			return linux.LargeFiles(c, a.Path, a.MinMiB)
		})
	})
	s.route("GET "+base+"files", hostOperate, false, 30*time.Second, func(q *request) (any, error) {
		p := q.r.URL.Query().Get("path")
		return s.files(q, p, operation{}, func(c *remote.Tools) (any, error) {
			return c.Directory(p)
		})
	})
	s.route("GET "+base+"files/text", hostOperate, false, 30*time.Second, func(q *request) (any, error) {
		p := q.r.URL.Query().Get("path")
		return s.files(q, p, operation{action: "file.read"}, func(c *remote.Tools) (any, error) {
			file, err := c.ReadText(p)
			if version := q.r.URL.Query().Get("version"); err == nil && version != "" && file.Version != version {
				return nil, linux.ErrChanged
			}
			return file, err
		})
	})
	s.route("POST "+base+"files", hostOperate, true, 40*time.Second, func(q *request) (any, error) {
		a, err := decode[linux.FileChange](q)
		if err != nil {
			return nil, err
		}
		if err := a.Validate(); err != nil {
			return nil, err
		}
		return s.execute(q, mutation(a.Change()), func(_ context.Context, c *remote.Tools, _ inventory.Host) (any, error) {
			return nil, c.ChangeFile(a)
		})
	})
	s.route("POST "+base+"files/relay", hostOperate, true, 15*time.Minute, s.relay)
	s.route("POST "+base+"files/upload", hostOperate, true, 10*time.Minute, s.upload)
	s.route("GET "+base+"files/checksum", hostOperate, false, 10*time.Minute, s.checksum)
	s.route("GET "+base+"files/download", hostOperate, false, 10*time.Minute, s.download)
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
	p := q.r.URL.Query().Get("path")
	if q.r.ContentLength < 0 || q.r.ContentLength > linux.MaxTransfer {
		return nil, linux.ErrTooLarge
	}
	if q.r.Header.Get("Content-Type") != "application/octet-stream" {
		return nil, errInput
	}
	values := q.r.Header.Values("X-Portal-SHA256")
	expected := q.r.Header.Get("X-Portal-SHA256")
	if len(values) > 1 || len(values) == 1 && !linux.IsSHA256(expected) {
		return nil, errInput
	}
	var sum string
	_, err := s.files(q, p, operation{action: "file.upload", mutation: true}, func(c *remote.Tools) (any, error) {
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
	return s.files(q, p, operation{action: "file.checksum"}, func(c *remote.Tools) (any, error) {
		return c.Checksum(p, version)
	})
}

func (s *Server) download(q *request) (any, error) {
	p := q.r.URL.Query().Get("path")
	return s.files(q, p, operation{action: "file.download"}, func(c *remote.Tools) (any, error) {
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
