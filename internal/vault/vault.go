// Package vault provides record encryption and domain-separated audit keys.
package vault

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
)

const KeySize = chacha20poly1305.KeySize

var (
	ErrKey  = errors.New("invalid key size")
	ErrOpen = errors.New("cannot authenticate encrypted data")
)

type Vault struct {
	box cipher.AEAD
	mac []byte
}

func RandomKey() []byte {
	k := make([]byte, KeySize)
	rand.Read(k)
	return k
}

// Derive never uses a key for both encryption and authentication. The input
// must be a high-entropy secret, never a password.
func Derive(key []byte, purpose string) (*Vault, error) {
	if len(key) != KeySize {
		return nil, ErrKey
	}
	enc, err := hkdf.Key(sha256.New, key, nil, "portal/v1/"+purpose+"/box", KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(enc)
	box, err := chacha20poly1305.NewX(enc)
	if err != nil {
		return nil, err
	}
	mac, err := hkdf.Key(sha256.New, key, nil, "portal/v1/"+purpose+"/audit", KeySize)
	if err != nil {
		return nil, err
	}
	return &Vault{box: box, mac: mac}, nil
}

// Seal prefixes a fresh 192-bit nonce to the authenticated ciphertext. Binding
// the bucket and record ID prevents moving a ciphertext to another record.
func (v *Vault) Seal(plain, binding []byte) []byte {
	n := v.box.NonceSize()
	out := make([]byte, n, n+len(plain)+v.box.Overhead())
	rand.Read(out)
	return v.box.Seal(out, out[:n], plain, binding)
}

func (v *Vault) Open(data, binding []byte) ([]byte, error) {
	n := v.box.NonceSize()
	if len(data) < n+v.box.Overhead() {
		return nil, ErrOpen
	}
	plain, err := v.box.Open(nil, data[:n], data[n:], binding)
	if err != nil {
		return nil, ErrOpen
	}
	return plain, nil
}

func (v *Vault) MAC(data []byte) string {
	m := hmac.New(sha256.New, v.mac)
	m.Write(data)
	return hex.EncodeToString(m.Sum(nil))
}

// NewData generates an independent data-encryption key. On a routine offline
// rotation only the domain-separated audit MAC key is retained so historic
// event signatures and previously exported chain heads remain stable. The
// previous data and master keys are not stored in the new envelope.
func (master *Vault) NewData(binding []byte, previous *Vault) (*Vault, []byte, error) {
	seed := RandomKey()
	defer clear(seed)
	v, err := Derive(seed, "data")
	if err != nil {
		return nil, nil, err
	}
	if previous == nil {
		return v, master.Seal(seed, binding), nil
	}
	copy(v.mac, previous.mac)
	var payload [KeySize * 2]byte
	defer clear(payload[:])
	copy(payload[:], seed)
	copy(payload[KeySize:], v.mac)
	return v, master.Seal(payload[:], binding), nil
}

func (master *Vault) OpenData(envelope, binding []byte) (*Vault, error) {
	plain, err := master.Open(envelope, binding)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	if len(plain) != KeySize && len(plain) != 2*KeySize {
		return nil, ErrKey
	}
	v, err := Derive(plain[:KeySize], "data")
	if err != nil {
		return nil, err
	}
	if len(plain) == 2*KeySize {
		copy(v.mac, plain[KeySize:])
	}
	return v, nil
}
