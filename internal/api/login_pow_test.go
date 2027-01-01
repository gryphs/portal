package api

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/argon2"
	"portal/internal/identity"
)

func testLoginCost() loginCost {
	return loginCost{Rounds: 4, Bits: 3, MemoryKiB: 32, Iterations: 1}
}

// Follow the public wire format, independently of the server verifier.
func solveChallenge(t *testing.T, ch loginChallenge) loginProof {
	t.Helper()
	if ch.Challenge == "" || ch.Algorithm != "argon2id-chain-v1" || ch.Bits == 0 || ch.Rounds == 0 || ch.TTL != 120 {
		t.Fatal("invalid challenge parameters")
	}
	work := loginProof{Challenge: ch.Challenge}
	salt := []byte(ch.Challenge)
	for range ch.Rounds {
		for n := uint32(0); ; n++ {
			input := binary.BigEndian.AppendUint32(nil, n)
			digest := argon2.IDKey(input, salt, ch.Iterations, ch.MemoryKiB, 1, 32)
			if digest[0] < 1<<(8-ch.Bits) {
				work.Nonces = append(work.Nonces, n)
				salt = digest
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
	p.cost = testLoginCost()
	ch, err := p.issue("192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	proof := solveChallenge(t, ch)
	other := newLoginWork()
	other.cost = p.cost
	if p.consume(proof, "192.0.2.2") != errLoginProof || other.consume(proof, "192.0.2.1") != errLoginProof {
		t.Fatal("accepted another address or instance")
	}
	// Damage the final link. Even a failed check must spend its token.
	ch, _ = p.issue("192.0.2.1")
	good := solveChallenge(t, ch)
	bad := loginProof{good.Challenge, append([]uint32(nil), good.Nonces...)}
	last := len(bad.Nonces) - 1
	for p.cost.valid(bad) {
		bad.Nonces[last]++
		if bad.Nonces[last] > good.Nonces[last]+128 {
			t.Fatal("verifier accepted 128 consecutive alternatives")
		}
	}
	if p.consume(bad, "192.0.2.1") != errLoginProof || p.consume(good, "192.0.2.1") != errLoginProof {
		t.Fatal("accepted invalid work or reused its challenge")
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
		p.cost = testLoginCost()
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

func TestLoginWorkAgeAndBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newLoginWork()
		if p.cost != (loginCost{Rounds: 20, Bits: 6, MemoryKiB: 1024, Iterations: 1, MinAgeMS: 3500}) {
			t.Fatal("unexpected production profile")
		}
		p.cost = testLoginCost()
		p.cost.MinAgeMS = 3500
		issue := func(ip string) loginProof {
			ch, err := p.issue(ip)
			if err != nil {
				t.Fatal(err)
			}
			return solveChallenge(t, ch)
		}
		proofs := []loginProof{issue("ip"), issue("ip"), issue("ip"), issue("ip")}
		other := issue("other")
		time.Sleep(3500*time.Millisecond - time.Nanosecond)
		if p.consume(proofs[0], "ip") != errLoginProof || len(p.used) != 0 || len(p.sources) != 0 {
			t.Fatal("early proof accepted or charged")
		}
		time.Sleep(time.Nanosecond)
		for range cap(p.checks) {
			p.checks <- struct{}{}
		}
		if p.consume(proofs[0], "ip") != identity.ErrBusy {
			t.Fatal("ignored verification capacity")
		}
		for range cap(p.checks) {
			<-p.checks
		}
		for _, proof := range proofs[:3] {
			if err := p.consume(proof, "ip"); err != nil {
				t.Fatal(err)
			}
		}
		if p.consume(proofs[3], "ip") != identity.ErrBusy || p.consume(other, "other") != nil {
			t.Fatal("burst limit or source isolation")
		}
		time.Sleep(3500 * time.Millisecond)
		if err := p.consume(proofs[3], "ip"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(11 * time.Second)
		p.clean()
		if len(p.sources) != 0 || len(p.used) != 5 {
			t.Fatal("source cleanup")
		}
	})
}
