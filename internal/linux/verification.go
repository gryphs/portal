package linux

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"

	"github.com/pkg/sftp"
)

// Checksum covers the bytes read from the pinned SFTP peer. A digest does
// not establish the trustworthiness of a compromised host or lock the file.
type Checksum struct {
	Version string `json:"version"`
	Size    int64  `json:"size"`
	Digest  string `json:"digest"`
}

func IsSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	for _, r := range value {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

func FileChecksum(ctx context.Context, c *sftp.Client, path, version string) (Checksum, error) {
	if !IsSHA256(version) {
		return Checksum{}, ErrInput
	}
	return readDigest(ctx, c, path, version)
}

func readDigest(ctx context.Context, c *sftp.Client, path, version string) (Checksum, error) {
	if err := ctx.Err(); err != nil {
		return Checksum{}, err
	}
	f, info, err := openRegular(c, path, MaxTransfer)
	if err != nil {
		return Checksum{}, err
	}
	defer f.Close()
	if version != "" && info.Version != version {
		return Checksum{}, ErrChanged
	}
	sum := sha256.New()
	buf := make([]byte, min(int64(transferBlock), info.Size))
	defer clear(buf)
	for remaining := info.Size; remaining > 0; {
		if err := ctx.Err(); err != nil {
			return Checksum{}, err
		}
		part := buf[:min(int64(len(buf)), remaining)]
		if _, err := io.ReadFull(f, part); err != nil {
			return Checksum{}, ErrFileOperation
		}
		sum.Write(part)
		remaining -= int64(len(part))
	}
	// An opened handle and the current path must still describe the file
	// whose metadata the UI selected. No recursive traversal or shell command.
	current, err := c.Lstat(path)
	if err != nil || fileInfo(path, current).Version != info.Version {
		return Checksum{}, ErrChanged
	}
	if err := ctx.Err(); err != nil {
		return Checksum{}, err
	}
	return Checksum{Version: info.Version, Size: info.Size, Digest: hex.EncodeToString(sum.Sum(nil))}, nil
}

// UploadVerified checks both the inbound stream and an independent read of
// the temporary SFTP file. Only a verified file may acquire its final name.
// Older clients can omit the browser hash. Remote read-back remains mandatory.
func UploadVerified(ctx context.Context, c *sftp.Client, path string, r io.Reader, size int64, expected string) (string, error) {
	if !mutable(path) {
		return "", ErrProtected
	}
	if size < 0 || size > MaxTransfer {
		return "", ErrTooLarge
	}
	if expected != "" && !IsSHA256(expected) {
		return "", ErrInput
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := absent(c, path); err != nil {
		return "", err
	}

	stream := sha256.New()
	var digest string
	write := func(f *sftp.File) error {
		n, err := io.Copy(f, io.LimitReader(io.TeeReader(r, stream), size+1))
		if err != nil || n != size {
			return ErrFileOperation
		}
		digest = hex.EncodeToString(stream.Sum(nil))
		if expected != "" && expected != digest {
			return ErrVerification
		}
		return ctx.Err()
	}
	verify := func(tmp string) error {
		result, err := readDigest(ctx, c, tmp, "")
		if err != nil {
			return err
		}
		if result.Size != size || result.Digest != digest {
			return ErrVerification
		}
		if err := absent(c, path); err != nil {
			return err
		}
		return ctx.Err()
	}
	if err := publishVerified(c, path, nil, "", write, verify); err != nil {
		return "", err
	}
	return digest, nil
}
