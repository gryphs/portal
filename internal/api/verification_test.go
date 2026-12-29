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
	n := c.addNamedHost("app", sshtest.New(t, fixtureCommand))
	base := "hosts/" + n.ID + "/files"
	data := bytes.Repeat([]byte("binary transfer sample"), 19000)
	raw := sha256.Sum256(data)
	expected := hex.EncodeToString(raw[:])
	upload := func(hash string, status int) {
		req, err := http.NewRequestWithContext(t.Context(), "POST", testURL+"/api/"+base+"/upload?path=/new", bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", c.origin)
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("X-Portal-CSRF", c.csrf)
		req.Header.Set("X-Portal-Session", c.identity)
		req.Header.Set("X-Portal-Revision", c.rev)
		req.Header.Set("X-Portal-SHA256", hash)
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
	upload("bad", 400)
	upload(strings.Repeat("1", 64), 409)
	c.call("GET", base+"/download?path=/new", nil, 404)
	upload(expected, 204)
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
