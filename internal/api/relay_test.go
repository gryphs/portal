package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"portal/internal/linux"
	"portal/internal/sshtest"
)

func TestMultiHostRelay(t *testing.T) {
	c := fixture(t)
	c.login("admin", loginPassword)
	from := c.addNamedHost("api-gateway", sshtest.New(t, fixtureCommand))
	to := c.addNamedHost("backup", sshtest.New(t, fixtureCommand))
	src := "hosts/" + from.ID + "/files"
	dest := "hosts/" + to.ID + "/files"
	const data = "only on the two authorized nodes"
	c.write(src, map[string]string{"action": "create", "path": "/origin", "content": data}, 204)
	var listing linux.Directory
	if err := json.Unmarshal(c.call("GET", src+"?path=/", nil, 200), &listing); err != nil || len(listing.Items) != 1 {
		t.Fatal(err)
	}
	in := relayRequest{Source: "/origin", Version: listing.Items[0].Version, Destination: "/new", Target: to.ID, TargetRevision: to.Revision}
	c.call("POST", src+"/relay", in, 403)
	p := c.preview(src+"/relay", in)
	if !strings.Contains(strings.Join(p.Commands, "\n"), in.Destination) || !strings.Contains(p.Node, from.Name) {
		t.Fatal("incomplete relay preview")
	}
	third := sshtest.New(t, fixtureCommand)
	alternate := c.addNamedHost("alternate", third)
	other := in
	other.Target, other.TargetRevision = alternate.ID, alternate.Revision
	c.callWithApproval("POST", src+"/relay", other, 403, p.Confirmations[0])
	if third.Subsystems.Load() != 0 {
		t.Fatal("different destination received SFTP connection")
	}
	other = in
	other.Target = from.ID
	c.call("POST", src+"/relay", other, 400)
	other = in
	other.TargetRevision++
	c.call("POST", src+"/relay", other, 409)
	other = in
	other.Version = strings.Repeat("x", 64)
	c.call("POST", src+"/relay", other, 400)
	other.Version = strings.Repeat("0", 64)
	c.write(src+"/relay", other, 409)
	c.rev = "2"
	c.call("POST", src+"/relay", in, 409)
	c.rev = "1"
	c.call("POST", "members", map[string]any{"name": "limited", "role": "operator", "password": loginPassword, "hosts": []string{from.ID}}, 200)
	limited := *c
	limited.cookie = nil
	limited.login("limited", loginPassword)
	limited.call("PUT", "password", map[string]string{"oldPassword": loginPassword, "newPassword": loginPassword + "!"}, 204)
	limited.login("limited", loginPassword+"!")
	limited.call("POST", src+"/relay/preview", in, 403)
	limited.call("POST", src+"/relay", in, 403)
	limited.call("POST", dest+"/relay", in, 403)
	c.call("GET", dest+"/download?path=/new", nil, 404)
	out := c.write(src+"/relay", in, 200)
	records := bytes.Split(bytes.TrimSpace(out), []byte("\n"))
	if len(records) != 5 || bytes.Contains(out, []byte(data)) {
		t.Fatalf("progress response %q", out)
	}
	for i, stage := range []string{"copy", "copy", "verify", "verify", "done"} {
		var v relayUpdate
		if err := json.Unmarshal(records[i], &v); err != nil || stage != v.Phase {
			t.Fatal(stage, err, v)
		}
		sum := sha256.Sum256([]byte(data))
		if stage == "done" && v.Digest != hex.EncodeToString(sum[:]) {
			t.Fatal("missing verified digest")
		}
	}
	c.write(src+"/relay", in, 409)
	if string(c.call("GET", dest+"/download?path=/new", nil, 200)) != data {
		t.Fatal("incorrect target content")
	}
	audit := string(c.call("GET", "audit", nil, 200))
	if strings.Contains(audit, data) || !strings.Contains(audit, "file.relay") || !strings.Contains(audit, to.ID) {
		t.Fatal("incorrect audit record")
	}
}
