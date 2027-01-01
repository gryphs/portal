package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"sync"
	"time"

	"golang.org/x/time/rate"
	"portal/internal/identity"
)

const (
	loginTTL          = 2 * time.Minute
	loginRounds       = 4
	loginBits         = 15
	maxUsedChallenges = 4096
)

type loginChallenge struct {
	Challenge string `json:"challenge"`
	TTL       int    `json:"ttlSeconds"`
	Rounds    int    `json:"rounds"`
	Bits      int    `json:"bits"`
}

type loginProof struct {
	Challenge string   `json:"challenge"`
	Nonces    []uint32 `json:"nonces"`
}

// Issuing a challenge retains no per-request state. Only valid solutions
// need a replay entry. Deadlines use elapsed time under a process-local key.
type loginWork struct {
	key    [32]byte
	start  time.Time
	issues *rate.Limiter
	mu     sync.Mutex
	used   map[[16]byte]time.Duration
}

func newLoginWork() *loginWork {
	p := &loginWork{start: time.Now(), issues: rate.NewLimiter(32, 128), used: make(map[[16]byte]time.Duration)}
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
	return loginChallenge{token, int(loginTTL.Seconds()), loginRounds, loginBits}, nil
}

// Independent rounds reduce variance in browser solve time. Each SHA-256
// input is the ASCII challenge, a one-byte round index and a big-endian nonce.
func validWork(proof loginProof) bool {
	if len(proof.Nonces) != loginRounds {
		return false
	}
	input := append([]byte(proof.Challenge), 0, 0, 0, 0, 0)
	for i, nonce := range proof.Nonces {
		input[len(input)-5] = byte(i)
		binary.BigEndian.PutUint32(input[len(input)-4:], nonce)
		digest := sha256.Sum256(input)
		if binary.BigEndian.Uint16(digest[:2])>>(16-loginBits) != 0 {
			return false
		}
	}
	return true
}

func (p *loginWork) consume(proof loginProof, ip string) error {
	if len(proof.Challenge) != base64.RawURLEncoding.EncodedLen(24+sha256.Size) {
		return errLoginProof
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(proof.Challenge)
	if err != nil || len(raw) != 24+sha256.Size || !hmac.Equal(raw[24:], p.sign(raw[:24], ip)) {
		return errLoginProof
	}
	deadline := time.Duration(binary.BigEndian.Uint64(raw[16:24]))
	if !validWork(proof) {
		return errLoginProof
	}
	id := [16]byte(raw[:16])
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, used := p.used[id]; used || time.Since(p.start) >= deadline {
		return errLoginProof
	}
	if len(p.used) >= maxUsedChallenges {
		return identity.ErrBusy
	}
	p.used[id] = deadline
	return nil
}

func (p *loginWork) clean() {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Since(p.start)
	for id, deadline := range p.used {
		if now >= deadline {
			delete(p.used, id)
		}
	}
}
