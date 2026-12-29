package remote

import (
	"io"

	"github.com/pkg/sftp"
)

// SFTP limits protocol input as well as payloads. In particular a directory
// listing cannot consume arbitrary amounts of memory by streaming names.
func (c *Connection) SFTP(protocolLimit int64, fn func(*sftp.Client) error) error {
	session, err := c.NewSession()
	if err != nil {
		return ErrConnect
	}
	defer session.Close()
	input, err := session.StdinPipe()
	if err != nil {
		return ErrConnect
	}
	output, err := session.StdoutPipe()
	if err != nil {
		return ErrConnect
	}
	session.Stderr = io.Discard
	if err := session.RequestSubsystem("sftp"); err != nil {
		return ErrSFTP
	}
	client, err := sftp.NewClientPipe(io.LimitReader(output, protocolLimit), input, sftp.MaxConcurrentRequestsPerFile(8), sftp.UseConcurrentWrites(true))
	if err != nil {
		return ErrSFTP
	}
	defer client.Close()
	return fn(client)
}
