package api

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"sync"
	"time"

	"portal/internal/inventory"
	"portal/internal/linux"
	"portal/internal/remote"
)

// A confirmed POST must return the one-use reference from its read-only
// preview. This binds the UI's decision to the exact write, without asking
// for credentials or extending the account's recent-authentication window.
const (
	reviewTTL    = 3 * time.Minute
	transferTTL  = 10 * time.Minute
	maxBatch     = 25
	maxApprovals = 2048
)

var errApproval = errors.New("missing or invalid write confirmation")

type reviewer struct {
	session, ip, host string
	revision          uint64
	revoked           <-chan struct{}
}

func (q *request) reviewer(h inventory.Host) reviewer {
	return reviewer{q.session.ID, q.ip, h.ID, h.Revision, q.session.Context.Done()}
}

func (r reviewer) active() bool {
	select {
	case <-r.revoked:
		return false
	default:
		return r.session != "" && r.ip != "" && r.host != "" && r.revision != 0 && r.revoked != nil
	}
}

// scope must exactly match the request sent after confirmation. The
// transport grant may in addition pin server-observed unit state.
type reviewedWrite struct {
	scope     writeScope
	transport linux.Change
}

type confirmation struct {
	owner   reviewer
	expires time.Time
	write   reviewedWrite
}

type approvalStore struct {
	mu      sync.Mutex
	pending map[[32]byte]confirmation
}

func (a *approvalStore) clean() {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for key, v := range a.pending {
		if !now.Before(v.expires) || !v.owner.active() {
			delete(a.pending, key)
		}
	}
}

// A batch returns a separate reference for each file, in displayed order.
// Only hashes of these references are retained on the server.
func (a *approvalStore) review(owner reviewer, writes []reviewedWrite) ([]string, time.Time, error) {
	if !owner.active() || len(writes) == 0 || len(writes) > maxBatch {
		return nil, time.Time{}, errApproval
	}
	ttl := reviewTTL
	for _, w := range writes {
		if !w.scope.valid() || !w.transport.MatchesPreview(w.scope.grant) || len(writes) > 1 && w.transport.Action != "file.upload" {
			return nil, time.Time{}, errApproval
		}
		if w.transport.Action == "file.upload" || w.transport.Action == "file.relay" {
			ttl = transferTTL // Include time queued behind other transfers.
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == nil {
		a.pending = make(map[[32]byte]confirmation)
	}
	n := 0
	for _, v := range a.pending {
		if v.owner.session == owner.session {
			n++
		}
	}
	if len(a.pending)+len(writes) > maxApprovals || n+len(writes) > 10*maxBatch {
		return nil, time.Time{}, remote.ErrBusy
	}
	expires := time.Now().Add(ttl)
	tokens := make([]string, len(writes))
	for i, w := range writes {
		token := rand.Text() + rand.Text()
		a.pending[sha256.Sum256([]byte(token))] = confirmation{owner, expires, w}
		tokens[i] = token
	}
	return tokens, expires, nil
}

func (a *approvalStore) consume(headers []string, owner reviewer, scope writeScope) (linux.Change, error) {
	if len(headers) != 1 || headers[0] == "" || len(headers[0]) > 128 {
		return linux.Change{}, errApproval
	}
	key := sha256.Sum256([]byte(headers[0]))
	a.mu.Lock()
	defer a.mu.Unlock()
	v, ok := a.pending[key]
	if !ok || v.owner != owner || !owner.active() {
		return linux.Change{}, errApproval
	}
	// A mismatched request made by this session burns its token too.
	delete(a.pending, key)
	if !time.Now().Before(v.expires) || v.write.scope != scope {
		return linux.Change{}, errApproval
	}
	return v.write.transport, nil
}
