package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"portal/internal/identity"
	"portal/internal/platform"
	"portal/internal/service"
	"portal/internal/store"
)

func testCLI(t *testing.T, password string) (cli, *bytes.Buffer) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	if _, err := f.WriteString(password); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	return cli{f, &out, &out, false}, &out
}

func TestCLIOptions(t *testing.T) {
	c, b := testCLI(t, "")
	for _, args := range [][]string{{"--help"}, {"version"}, {"unit", "--bind=::1"}, {"cert", "--help"}, {"help", "restore"}} {
		b.Reset()
		if err := c.run(args); err != nil || b.Len() == 0 {
			t.Fatal(args, b.String(), err)
		}
	}
	for _, args := range [][]string{{"serve", "--san=bad:name"}, {"install", "--bind=127.0.0.1:8000"}, {"--password=should-not-be-echoed"}, {"cert", "--system", "--key-file=/tmp/x"}, {"init", "--key-file=.portal/portal.crt"}, {"init", "--data-dir=.", "--key-file=portal.db"}, {"uninstall", "--purge"}, {"verify", "--checkpoint="}, {"verify", "--save-checkpoint= "}, {"rotate-key"}, {"rotate-key", "--old-key-out=previous", "--resume"}, {"cert", "--san=host.example"}, {"run", "--ssh-cidr=bad"}, {"status", "anything"}, {"bad"}} {
		b.Reset()
		if _, err := c.parse(args); err == nil || strings.Contains(b.String()+err.Error(), "should-not-be-echoed") {
			t.Fatal(args, err)
		}
	}
	c.managed = true
	cfg, err := c.parse([]string{"backup", "--out=a"})
	if err != nil || cfg.paths != service.System().Paths() {
		t.Fatal(cfg, err)
	}
	cfg, err = c.parse([]string{"serve", "--data-dir=/tmp/deploy", "--key-file=/run/credentials/portal.service/master.key"})
	if err != nil || cfg.paths.Dir != "/tmp/deploy" || cfg.paths.Key != "/run/credentials/portal.service/master.key" {
		t.Fatal(cfg, err)
	}
	cfg, err = c.parse(nil)
	if err != nil || cfg.action != "status" {
		t.Fatal(cfg, err)
	}
}

func TestCLIAccountName(t *testing.T) {
	c, _ := testCLI(t, "")
	for _, action := range []string{"install", "init", "run", "reset-password"} {
		cfg, err := c.parse([]string{action})
		if err != nil || cfg.adminSet || cfg.admin != "" {
			t.Fatal(action, cfg.admin, err)
		}
		for _, flag := range []string{"--admin=", "--admin=bad/name", "--admin=-bad"} {
			if _, err := c.parse([]string{action, flag}); !errors.Is(err, identity.ErrName) {
				t.Fatal(action, flag, err)
			}
		}
		cfg, err = c.parse([]string{action, "--admin=  Portal.Owner-2_  "})
		if err != nil || !cfg.adminSet || cfg.admin != "portal.owner-2_" {
			t.Fatal(action, cfg.admin, err)
		}
	}
}

func TestCLIPassword(t *testing.T) {
	for _, pw := range []string{"", "\n", strings.Repeat("x", 513), strings.Repeat("x", 2048)} {
		c, _ := testCLI(t, pw)
		if _, err := c.password(true); !errors.Is(err, identity.ErrPassword) {
			t.Fatal(err)
		}
	}
	c, _ := testCLI(t, "  long complex sentence ending in a space \r\nignored")
	if _, err := c.password(false); err == nil {
		t.Fatal("non-tty password silently read")
	}
	pw, err := c.password(true)
	if err != nil || pw != "  long complex sentence ending in a space " {
		t.Fatal("password handling")
	}
}

func TestCLIRecovery(t *testing.T) {
	dir := t.TempDir()
	paths := platform.Paths{Dir: filepath.Join(dir, "instance"), Key: filepath.Join(dir, "keys", "master.key")}
	s := []string{"--data-dir=" + paths.Dir, "--key-file=" + paths.Key}
	const password = "A phrase with more than 15 letters"
	c, out := testCLI(t, password+"\n")
	run := func(action string, flags ...string) {
		t.Helper()
		out.Reset()
		args := append([]string{action}, s...)
		if err := c.run(append(args, flags...)); err != nil {
			t.Fatal(action, err)
		}
		if strings.Contains(out.String(), password) {
			t.Fatal("password echoed")
		}
	}
	for _, flags := range [][]string{nil, {"--password-stdin"}} {
		args := append([]string{"init"}, s...)
		if err := c.run(append(args, flags...)); err == nil || !strings.Contains(err.Error(), "--admin") {
			t.Fatal("initialization accepted an implicit account name", err)
		}
		if ready, err := paths.Initialized(); ready || err != nil {
			t.Fatal("instance changed before an explicit account name was supplied", ready, err)
		}
	}
	run("init", "--admin=Portal.Owner", "--password-stdin", "--san=portal.example")
	if !strings.Contains(out.String(), "11888") || !strings.Contains(out.String(), "portal.example") {
		t.Fatal(out.String())
	}
	old, err := paths.PublicCertificate()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.run(append([]string{"init"}, s...)); !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
	run("cert", "--pem")
	if !bytes.Equal(out.Bytes(), old.Public) {
		t.Fatal("invalid PEM")
	}
	run("cert", "--renew", "--san=example.net")
	if strings.Contains(out.String(), old.Fingerprint) || !strings.Contains(out.String(), "example.net") {
		t.Fatal(out.String())
	}
	checkpoint := filepath.Join(dir, "external.json")
	run("verify", "--save-checkpoint="+checkpoint)
	if err := c.run(append([]string{"verify", "--save-checkpoint=" + checkpoint}, s...)); err == nil {
		t.Fatal("overwrote checkpoint")
	}
	run("verify", "--checkpoint="+checkpoint)
	snapshot := filepath.Join(dir, "snapshot")
	run("backup", "--out="+snapshot)
	prev := filepath.Join(dir, "previous")
	run("rotate-key", "--old-key-out="+prev)
	run("verify", "--checkpoint="+checkpoint)
	c, out = testCLI(t, "different password, still quite long")
	if err := c.run(append([]string{"reset-password", "--password-stdin"}, s...)); err == nil || !strings.Contains(err.Error(), "--admin") {
		t.Fatal("recovery accepted an implicit account name", err)
	}
	run("reset-password", "--admin=portal.owner", "--password-stdin", "--reset-mfa")
	newer := filepath.Join(dir, "after-rotation.json")
	run("verify", "--checkpoint="+checkpoint, "--save-checkpoint="+newer)
	s[0] = "--data-dir=" + filepath.Join(dir, "recovered")
	s[1] = "--key-file=" + prev
	run("restore", "--from="+snapshot)
	run("verify", "--checkpoint="+checkpoint)
	if err := c.run(append([]string{"verify", "--checkpoint=" + newer}, s...)); !errors.Is(err, store.ErrBehind) {
		t.Fatal("undetected backup rollback", err)
	}
}

func TestManagedFlagsPreserveUnspecifiedPolicy(t *testing.T) {
	c, _ := testCLI(t, "")
	cfg, err := c.parse([]string{"upgrade"})
	if err != nil || cfg.changes.Bind != nil || cfg.changes.Networks != nil {
		t.Fatal(err)
	}
	cfg, err = c.parse([]string{"configure", "--bind=127.0.0.1"})
	if err != nil || cfg.changes.Bind == nil || *cfg.changes.Bind != "127.0.0.1" || cfg.changes.Networks != nil {
		t.Fatal(err)
	}
	cfg, err = c.parse([]string{"configure", "--ssh-cidr="})
	if err != nil || cfg.changes.Networks == nil || *cfg.changes.Networks != "" || cfg.changes.Bind != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"configure"}, {"rollback", "--ssh-cidr="}, {"upgrade", "--bind=127.0.0.1:8080"}, {"configure", "--ssh-cidr=10.1.1.0/56"}} {
		if _, err := c.parse(args); err == nil {
			t.Fatal(args)
		}
	}
}

func TestClientNetworkFlags(t *testing.T) {
	c, _ := testCLI(t, "")
	for _, action := range []string{"unit", "install", "upgrade", "configure", "run", "serve"} {
		cfg, err := c.parse([]string{action, "--web-cidr=10.0.0.0/8"})
		if err != nil || cfg.changes.Clients == nil || !cfg.ingress.Allows("10.1.1.1:24133") || cfg.ingress.Allows("192.0.2.1:211") {
			t.Fatal(action, err)
		}
	}
	cfg, err := c.parse([]string{"configure", "--web-cidr="})
	if err != nil || cfg.changes.Clients == nil || *cfg.changes.Clients != "" || cfg.changes.Networks != nil {
		t.Fatal(err)
	}
	if _, err := c.parse([]string{"configure", "--web-cidr=192.0.2.4/0"}); err == nil {
		t.Fatal("unexpected widening")
	}
}

func TestProxyDomainFlags(t *testing.T) {
	c, _ := testCLI(t, "")
	for _, action := range []string{"unit", "install", "upgrade", "configure", "run", "serve"} {
		cfg, err := c.parse([]string{action, "--proxy-domain=Portal.Example, second.example,portal.example"})
		if err != nil || cfg.changes.ProxyDomains == nil || *cfg.changes.ProxyDomains != "portal.example,second.example" {
			t.Fatal(action, err)
		}
	}
	cfg, err := c.parse([]string{"configure", "--proxy-domain="})
	if err != nil || cfg.changes.ProxyDomains == nil || *cfg.changes.ProxyDomains != "" {
		t.Fatal(err)
	}
	for _, invalid := range []string{" ", "127.0.0.1", "::1", "*.example", "portal.example:443", "https://portal.example", "portal.example/path", "portal.example,", "portal.example\nUser=root", "portal.example --bind=::"} {
		if _, err := c.parse([]string{"upgrade", "--proxy-domain=" + invalid}); err == nil {
			t.Fatal("accepted", invalid)
		}
	}
}
