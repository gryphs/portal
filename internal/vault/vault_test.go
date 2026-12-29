package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRecordCryptography(t *testing.T) {
	key := RandomKey()
	if _, err := Derive(key[:4], "data"); !errors.Is(err, ErrKey) {
		t.Fatal(err)
	}
	v, err := Derive(key, "data")
	if err != nil {
		t.Fatal(err)
	}
	p := []byte("private credential")
	ad := []byte("host-id")
	a, b := v.Seal(p, ad), v.Seal(p, ad)
	if bytes.Equal(a, b) || bytes.Contains(a, p) {
		t.Fatal("missing randomization or encryption")
	}
	out, err := v.Open(a, ad)
	if err != nil || !bytes.Equal(out, p) {
		t.Fatal(err)
	}
	other, _ := Derive(key, "master")
	for _, test := range []struct {
		box           *Vault
		blob, binding []byte
	}{
		{other, a, ad}, {v, a, []byte("another-id")}, {v, b[:6], ad}, {v, b[:len(b)-1], ad},
	} {
		if _, err := test.box.Open(test.blob, test.binding); !errors.Is(err, ErrOpen) {
			t.Fatal(err)
		}
	}
}

func TestPrivateFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := PrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	key := RandomKey()
	path := filepath.Join(dir, "master.key")
	if err := WriteNew(path, key); err != nil {
		t.Fatal(err)
	}
	if err := WriteNew(path, RandomKey()); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	k, err := ReadKey(path)
	if err != nil || !bytes.Equal(k, key) {
		t.Fatal(err)
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadKey(path + ".link"); err == nil {
		t.Fatal("read symlink")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadKey(path); !errors.Is(err, ErrPermissions) {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := PrivateDir(dir); !errors.Is(err, ErrPermissions) {
		t.Fatal(err)
	}
}
