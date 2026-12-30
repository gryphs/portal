package linux

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"

	"github.com/pkg/sftp"
)

var ErrVerification = errors.New("destination verification failed")

// RelayProgress reports the byte count for the current phase only. Returning
// an error aborts the operation before publication.
type RelayProgress func(phase string, completed, total int64) error

const transferBlock = 256 << 10

func ValidateRelay(from, to, version string) error {
	if !mutable(to) {
		return ErrProtected
	}
	if !IsSHA256(version) || !scanAllowed(from) {
		return ErrInput
	}
	return nil
}

// Relay copies one ordinary file between independently pinned SFTP clients.
// The platform uses bounded memory and never opens a local staging file.
// Both SFTP servers remain trust boundaries. Their metadata is not a lock.
func Relay(ctx context.Context, source, destination *sftp.Client, from, to, version string, report RelayProgress) (string, error) {
	if err := ValidateRelay(from, to, version); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	in, info, err := openRegular(source, from, MaxTransfer)
	if err != nil {
		return "", err
	}
	defer in.Close()
	if info.Version != version {
		return "", ErrChanged
	}
	if err := absent(destination, to); err != nil {
		return "", err
	}
	buf := make([]byte, min(int64(transferBlock), info.Size))
	defer clear(buf)
	sum := sha256.New()
	pump := func(phase string, reader io.Reader, writer io.Writer) error {
		var n int64
		if err := report(phase, 0, info.Size); err != nil {
			return err
		}
		for n < info.Size {
			if err := ctx.Err(); err != nil {
				return err
			}
			block := buf[:min(int64(len(buf)), info.Size-n)]
			if _, err := io.ReadFull(reader, block); err != nil {
				return ErrFileOperation
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			count, err := writer.Write(block)
			if err != nil || count != len(block) {
				return ErrFileOperation
			}
			n += int64(count)
			if err := report(phase, n, info.Size); err != nil {
				return err
			}
		}
		return ctx.Err()
	}
	write := func(out *sftp.File) error {
		return pump("copy", in, io.MultiWriter(out, sum))
	}
	verify := func(temp string) error {
		check, stat, err := openRegular(destination, temp, MaxTransfer)
		if err != nil {
			return err
		}
		defer check.Close()
		if stat.Size != info.Size {
			return ErrVerification
		}
		other := sha256.New()
		if err := pump("verify", check, other); err != nil {
			return err
		}
		if !bytes.Equal(sum.Sum(nil), other.Sum(nil)) {
			return ErrVerification
		}
		// Abort when the original path was replaced or its size, timestamp,
		// permissions or owner changed during the transfer.
		now, err := checkedStat(source, from)
		if err != nil || fileInfo(from, now).Version != version {
			return ErrChanged
		}
		if err := absent(destination, to); err != nil {
			return err
		}
		return ctx.Err()
	}
	if err := publishVerified(destination, to, info.Size, nil, "", write, verify); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}
