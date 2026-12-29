package vault

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestStrictSystemdCredentialACL(t *testing.T) {
	// root:r--, user:60000:r--, group:---, mask:r--, other:---
	p, err := hex.DecodeString("0200000001000400ffffffff0200040060ea000004000000ffffffff10000400ffffffff20000000ffffffff")
	if err != nil || !credentialACL(p, 60000) {
		t.Fatal("expected systemd POSIX ACL", err)
	}
	for i := range p {
		modified := bytes.Clone(p)
		modified[i] ^= 4
		if credentialACL(modified, 60000) {
			t.Fatalf("accepted modified ACL byte %d", i)
		}
	}
	if credentialACL(p, 60001) || credentialACL(p, 0) || credentialACL(p[:len(p)-1], 60000) || credentialACL(append(p, 0), 60000) {
		t.Fatal("accepted non-service ACL")
	}
}

func TestOrdinaryGroupReadableKeysAreRejected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "master.key")
	if err := os.WriteFile(path, RandomKey(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0440); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"", dir, serviceCredentialDir} {
		t.Setenv("CREDENTIALS_DIRECTORY", value)
		if _, err := ReadKey(path); !errors.Is(err, ErrPermissions) {
			t.Fatal(err)
		}
	}
}
