package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"portal/internal/linux"
	"portal/internal/sshtest"
)

func TestUploadIntegrityAndChecksum(t *testing.T) {
	c := fixture(t)
	c.login("admin", loginPassword)
	node := sshtest.New(t, fixtureCommand)
	n := c.addNamedHost("app", node)
	base := "hosts/" + n.ID + "/files"
	data := bytes.Repeat([]byte("binary transfer sample"), 19000)
	raw := sha256.Sum256(data)
	expected := hex.EncodeToString(raw[:])
	upload := func(hash, confirmation string, status int) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), "POST", testURL+"/api/"+base+"/upload?path=/new", bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", c.origin)
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("X-Portal-CSRF", c.csrf)
		req.Header.Set("X-Portal-Session", c.identity)
		req.Header.Set("X-Portal-Revision", c.rev)
		if hash != "" {
			req.Header.Set("X-Portal-SHA256", hash)
		}
		if confirmation != "" {
			req.Header.Set("X-Portal-Confirmation", confirmation)
		}
		req.AddCookie(c.cookie)
		res, err := c.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		got := res.Header.Get("X-Portal-SHA256")
		if res.StatusCode != status || status == 204 && got != expected || status != 204 && got != "" {
			b, _ := io.ReadAll(res.Body)
			t.Fatal(res.StatusCode, status, string(b))
		}
	}
	size := int64(len(data))
	first := uploadIntent{"/new", size, expected}
	second := uploadIntent{"/other", size, expected}
	for _, items := range [][]uploadIntent{nil, {first, first}, {{"/new", size, ""}}, {{"/etc", size, expected}}, make([]uploadIntent, maxBatch+1)} {
		status := 400
		if len(items) == 1 && items[0].Path == "/etc" {
			status = 403
		}
		c.call("POST", base+"/upload/preview", map[string]any{"items": items}, status)
	}
	tokens := c.uploadTokens(base, first, second)
	if len(tokens) != 2 || tokens[0] == tokens[1] {
		t.Fatal("expected a separate confirmation per upload")
	}
	bad := strings.Repeat("1", 64)
	upload("", "", 400)
	upload("bad", "", 400)
	upload(expected, "", 403)
	upload(expected, tokens[1], 403)
	upload(expected, c.uploadTokens(base, uploadIntent{"/new", size - 1, expected})[0], 403)
	upload(bad, c.uploadTokens(base, first)[0], 403)
	if node.Subsystems.Load() != 0 {
		t.Fatal("unconfirmed or altered upload opened SFTP")
	}
	upload(bad, c.uploadTokens(base, uploadIntent{"/new", size, bad})[0], 409)
	c.call("GET", base+"/download?path=/new", nil, 404)
	upload(expected, tokens[0], 204)
	upload(expected, tokens[0], 403)
	var listing linux.Directory
	if err := json.Unmarshal(c.call("GET", base+"?path=/", nil, 200), &listing); err != nil || len(listing.Items) != 1 {
		t.Fatal(err)
	}
	version := listing.Items[0].Version
	url := base + "/checksum?path=/new&version="
	c.call("GET", url, nil, 400)
	c.call("GET", url+strings.Repeat("0", 64), nil, 409)
	var result linux.Checksum
	if err := json.Unmarshal(c.call("GET", url+version, nil, 200), &result); err != nil || result.Digest != expected || result.Size != int64(len(data)) || result.Version != version {
		t.Fatal(err, result)
	}
	audit := c.call("GET", "audit", nil, 200)
	if !bytes.Contains(audit, []byte("file.checksum")) || bytes.Contains(audit, []byte(expected)) || bytes.Contains(audit, []byte("binary transfer sample")) {
		t.Fatal("invalid audit detail")
	}
}

func TestStalledUploadReleased(t *testing.T) {
	for _, cause := range []string{"logout", "disconnect"} {
		t.Run(cause, func(t *testing.T) {
			c := fixture(t)
			user := c.login("admin", loginPassword)
			node := sshtest.New(t, fixtureCommand)
			h := c.addHost(node)
			base := "hosts/" + h.ID
			other := *c
			other.cookie = nil
			other.login("admin", loginPassword)

			// Leave most of the HTTP body pending. The node will have an
			// unpublished file when the login or SSH transport is revoked.
			r, w := io.Pipe()
			done := make(chan struct{})
			defer func() {
				w.Close()
				r.Close()
				<-done
			}()
			req, err := http.NewRequestWithContext(t.Context(), "POST", testURL+"/api/"+base+"/files/upload?path=/pending",
				io.MultiReader(bytes.NewReader(make([]byte, 65536)), r))
			if err != nil {
				close(done)
				t.Fatal(err)
			}
			req.ContentLength = 1 << 20
			req.Header.Set("Origin", c.origin)
			req.Header.Set("Content-Type", "application/octet-stream")
			req.Header.Set("X-Portal-CSRF", c.csrf)
			req.Header.Set("X-Portal-Session", c.identity)
			req.Header.Set("X-Portal-Revision", c.rev)
			hash := strings.Repeat("0", 64)
			req.Header.Set("X-Portal-SHA256", hash)
			req.Header.Set("X-Portal-Confirmation", c.uploadTokens(base+"/files", uploadIntent{"/pending", req.ContentLength, hash})[0])
			req.AddCookie(c.cookie)
			go func() {
				defer close(done)
				if resp, _ := c.http.Do(req); resp != nil {
					defer resp.Body.Close()
					if resp.StatusCode == http.StatusNoContent {
						t.Error("acknowledged unfinished upload")
					}
				}
			}()
			waitFor(t, func() bool { return node.Subsystems.Load() == 1 })
			waitFor(t, func() bool {
				b := other.call("GET", base+"/files?path=/", nil, 200)
				return bytes.Contains(b, []byte(".portal-"))
			})
			conns := node.Connections.Load()
			if cause == "logout" {
				if err := c.server.auth.Revoke(user, user.ID, "127.0.0.1"); err != nil {
					t.Fatal(err)
				}
			} else {
				node.Disconnect()
			}
			waitFor(t, func() bool { return c.server.nodes.SSHStats().Active == 0 })
			other.call("GET", base+"/services", nil, 200)
			if cause == "logout" && node.Connections.Load() != conns {
				t.Fatal("cancellation took down a shared transport")
			}
			b := other.call("GET", base+"/files?path=/", nil, 200)
			if bytes.Contains(b, []byte("/pending")) {
				t.Fatal("published partial file")
			}
		})
	}
}
