package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"portal/internal/identity"
)

// Follow the public wire format, independently of the server verifier.
func solveChallenge(t *testing.T, ch loginChallenge) loginProof {
	t.Helper()
	if ch.Challenge == "" || ch.Bits != 15 || ch.Rounds != 4 || ch.TTL != 120 {
		t.Fatal("invalid challenge parameters")
	}
	work := loginProof{Challenge: ch.Challenge}
	for i := range ch.Rounds {
		input := append([]byte(ch.Challenge), byte(i), 0, 0, 0, 0)
		for n := uint32(0); ; n++ {
			binary.BigEndian.PutUint32(input[len(input)-4:], n)
			digest := sha256.Sum256(input)
			if digest[0] == 0 && digest[1] < 2 {
				work.Nonces = append(work.Nonces, n)
				break
			}
		}
	}
	return work
}

func (c *testClient) loginBody(name, password, code string) map[string]any {
	c.t.Helper()
	var ch loginChallenge
	if err := json.Unmarshal(c.call("POST", "login/challenge", struct{}{}, 200), &ch); err != nil {
		c.t.Fatal(err)
	}
	return map[string]any{"name": name, "password": password, "code": code, "pow": solveChallenge(c.t, ch)}
}

func TestLoginRequiresFreshWork(t *testing.T) {
	c := fixture(t)
	c.origin = "https://other.invalid"
	c.call("POST", "login/challenge", struct{}{}, 403)
	c.origin = testURL
	c.call("POST", "login/challenge", map[string]string{"name": "admin"}, 400)
	body := c.loginBody("admin", loginPassword, "")
	proof := body["pow"].(loginProof)
	for _, bad := range []any{nil, loginProof{}, loginProof{proof.Challenge, proof.Nonces[:3]}, loginProof{proof.Challenge + "x", proof.Nonces}} {
		body["pow"] = bad
		if !bytes.Contains(c.call("POST", "login", body, 403), []byte("login_proof")) || c.cookie != nil {
			t.Fatal("invalid work reached authentication")
		}
	}
	delete(body, "pow")
	// Requests without proof must not exhaust the account's password budget.
	for range 13 {
		c.call("POST", "login", body, 403)
	}
	body["pow"] = proof
	body["password"] = "wrong"
	c.call("POST", "login", body, 401)
	body["password"] = loginPassword
	c.call("POST", "login", body, 403)
	c.login("admin", loginPassword)
}

func TestLoginWorkBindingAndReplay(t *testing.T) {
	p := newLoginWork()
	ch, err := p.issue("192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	proof := solveChallenge(t, ch)
	if p.consume(proof, "192.0.2.2") != errLoginProof || newLoginWork().consume(proof, "192.0.2.1") != errLoginProof {
		t.Fatal("accepted another address or instance")
	}
	// The solver returns the first matching nonce. Any lower one must fail.
	bad := loginProof{proof.Challenge, append([]uint32(nil), proof.Nonces...)}
	for i, nonce := range bad.Nonces {
		if nonce > 0 {
			bad.Nonces[i]--
			if p.consume(bad, "192.0.2.1") != errLoginProof {
				t.Fatal("accepted insufficient work")
			}
			break
		}
	}
	var wg sync.WaitGroup
	var successes atomic.Int32
	for range 16 {
		wg.Go(func() {
			if p.consume(proof, "192.0.2.1") == nil {
				successes.Add(1)
			}
		})
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatal("expected exactly one successful verification")
	}
}

func TestLoginWorkExpirationAndBounds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newLoginWork()
		ch, _ := p.issue("ip")
		other, _ := p.issue("ip")
		proof := solveChallenge(t, ch)
		unused := solveChallenge(t, other)
		for i := 2; i < p.issues.Burst(); i++ {
			if _, err := p.issue("ip"); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := p.issue("ip"); !errors.Is(err, identity.ErrBusy) || len(p.used) != 0 {
			t.Fatal("issuance limit or storage")
		}
		// Saturation must not evict a live entry to accept another proof.
		for i := range maxUsedChallenges {
			var key [16]byte
			binary.BigEndian.PutUint64(key[:], uint64(i))
			p.used[key] = time.Second
		}
		if err := p.consume(proof, "ip"); !errors.Is(err, identity.ErrBusy) || len(p.used) != maxUsedChallenges {
			t.Fatal("replay storage limit")
		}
		time.Sleep(loginTTL - time.Nanosecond)
		p.clean()
		if err := p.consume(proof, "ip"); err != nil {
			t.Fatal(err)
		}
		p.clean()
		if len(p.used) != 1 {
			t.Fatal("premature replay eviction")
		}
		time.Sleep(time.Nanosecond)
		p.clean()
		if len(p.used) != 0 || p.consume(unused, "ip") != errLoginProof || p.consume(proof, "ip") != errLoginProof {
			t.Fatal("expiry or cleanup")
		}
	})
}
