package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/time/rate"
	"portal/internal/identity"
)

const (
	loginTTL          = 2 * time.Minute
	loginAlgorithm    = "argon2id-chain-v1"
	maxUsedChallenges = 4096
)

// These costs are fixed by the server, never read from a submitted proof.
type loginCost struct {
	Rounds     int    `json:"rounds"`
	Bits       uint   `json:"bits"`
	MemoryKiB  uint32 `json:"memoryKiB"`
	Iterations uint32 `json:"iterations"`
	MinAgeMS   int    `json:"minAgeMS"`
}

type loginChallenge struct {
	Challenge string `json:"challenge"`
	TTL       int    `json:"ttlSeconds"`
	Algorithm string `json:"algorithm"`
	loginCost
}

type loginProof struct {
	Challenge string   `json:"challenge"`
	Nonces    []uint32 `json:"nonces"`
}

// Issuing a challenge retains no per-request state. Deadlines use
// elapsed time under a process-local key.
type loginWork struct {
	key     [32]byte
	start   time.Time
	issues  *rate.Limiter
	cost    loginCost
	checks  chan struct{}
	mu      sync.Mutex
	used    map[[16]byte]time.Duration
	sources map[string]*rate.Limiter
}

func newLoginWork() *loginWork {
	p := &loginWork{
		start: time.Now(), issues: rate.NewLimiter(32, 128),
		cost:   loginCost{Rounds: 20, Bits: 6, MemoryKiB: 1024, Iterations: 1, MinAgeMS: 3500},
		checks: make(chan struct{}, 2),
		used:   make(map[[16]byte]time.Duration), sources: make(map[string]*rate.Limiter),
	}
	rand.Read(p.key[:])
	return p
}

func (p *loginWork) sign(payload []byte, ip string) []byte {
	mac := hmac.New(sha256.New, p.key[:])
	mac.Write(payload)
	mac.Write([]byte(ip))
	return mac.Sum(nil)
}

func (p *loginWork) issue(ip string) (loginChallenge, error) {
	if !p.issues.Allow() {
		return loginChallenge{}, identity.ErrBusy
	}
	var payload [24]byte
	rand.Read(payload[:16])
	binary.BigEndian.PutUint64(payload[16:], uint64(time.Since(p.start)+loginTTL))
	token := base64.RawURLEncoding.EncodeToString(append(payload[:], p.sign(payload[:], ip)...))
	return loginChallenge{token, int(loginTTL.Seconds()), loginAlgorithm, p.cost}, nil
}

// Each round depends on the full digest of the previous solution. Check
// only the submitted counters, never repeat the search on the server.
func (c loginCost) valid(proof loginProof) bool {
	salt := []byte(proof.Challenge)
	var counter [4]byte
	for _, nonce := range proof.Nonces {
		binary.BigEndian.PutUint32(counter[:], nonce)
		salt = argon2.IDKey(counter[:], salt, c.Iterations, c.MemoryKiB, 1, 32)
		if salt[0]>>(8-c.Bits) != 0 {
			return false
		}
	}
	return true
}

func (p *loginWork) consume(proof loginProof, ip string) error {
	if len(proof.Nonces) != p.cost.Rounds || len(proof.Challenge) != base64.RawURLEncoding.EncodedLen(24+sha256.Size) {
		return errLoginProof
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(proof.Challenge)
	if err != nil || len(raw) != 24+sha256.Size || !hmac.Equal(raw[24:], p.sign(raw[:24], ip)) {
		return errLoginProof
	}
	deadline := time.Duration(binary.BigEndian.Uint64(raw[16:24]))
	// Claim before Argon2 to prevent concurrent replays from multiplying
	// verification work, including replays of a deliberately wrong answer.
	if err := p.claim([16]byte(raw[:16]), ip, deadline); err != nil {
		return err
	}
	defer func() { <-p.checks }()
	if !p.cost.valid(proof) || time.Since(p.start) >= deadline {
		return errLoginProof
	}
	return nil
}

func (p *loginWork) claim(id [16]byte, ip string, deadline time.Duration) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	remaining := deadline - now.Sub(p.start)
	delay := time.Duration(p.cost.MinAgeMS) * time.Millisecond
	if _, used := p.used[id]; used || remaining <= 0 || remaining > loginTTL-delay {
		return errLoginProof
	}
	if len(p.used) >= maxUsedChallenges {
		return identity.ErrBusy
	}
	// Bound simultaneous allocations globally and limit bursts of stockpiled
	// proofs per source, with room for concurrent logins behind a proxy.
	select {
	case p.checks <- struct{}{}:
	default:
		return identity.ErrBusy
	}
	limiter := p.sources[ip]
	if limiter == nil {
		limiter = rate.NewLimiter(rate.Every(delay), 3)
		p.sources[ip] = limiter
	}
	if !limiter.AllowN(now, 1) {
		<-p.checks
		return identity.ErrBusy
	}
	p.used[id] = deadline
	return nil
}

func (p *loginWork) clean() {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for ip, limiter := range p.sources {
		if limiter.TokensAt(now) >= float64(limiter.Burst()) {
			delete(p.sources, ip)
		}
	}
	elapsed := now.Sub(p.start)
	for id, deadline := range p.used {
		if elapsed >= deadline {
			delete(p.used, id)
		}
	}
}
