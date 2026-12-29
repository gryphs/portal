package linux

import (
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pkg/sftp"
)

type observedReader struct {
	r     io.Reader
	reads []int
}

func (r *observedReader) Read(p []byte) (int, error) {
	r.reads = append(r.reads, len(p))
	return r.r.Read(p)
}

func TestDownloadWindow(t *testing.T) {
	for _, size := range []int{0, 1, 1 << 15, transferBlock, transferBlock + 7, 2*transferBlock + 11} {
		content := bytes.Repeat([]byte{0xac}, size+30)
		reader := &observedReader{r: bytes.NewReader(content)}
		var dst bytes.Buffer // Implements ReaderFrom, like an HTTP/1 response.
		stream := downloadStream{&io.LimitedReader{R: reader, N: int64(size)}}
		n, err := io.Copy(&dst, stream)
		if err != nil || n != int64(size) || !bytes.Equal(dst.Bytes(), content[:size]) {
			t.Fatal(size, n, err)
		}
		if len(reader.reads) != (size+transferBlock-1)/transferBlock {
			t.Fatal("unexpected download read sizes", reader.reads)
		}
	}
}

// Add a fixed one-way delay to server responses without serializing them.
// This is an in-process benchmark of the SFTP request pipeline, not a WAN
// throughput guarantee. Only the test's own temporary file can be selected.
type responseLink struct {
	net.Conn
	queue chan packet
}
type packet struct {
	payload []byte
	at      time.Time
}

func (l *responseLink) Write(p []byte) (int, error) {
	l.queue <- packet{bytes.Clone(p), time.Now().Add(4 * time.Millisecond)}
	return len(p), nil
}
func (l *responseLink) forward() {
	for p := range l.queue {
		time.Sleep(time.Until(p.at))
		_, _ = l.Conn.Write(p.payload)
	}
}
func BenchmarkSFTPDownload(b *testing.B) {
	name := filepath.Join(b.TempDir(), "file.bin")
	const size = 2 << 20
	if err := os.WriteFile(name, make([]byte, size), 0600); err != nil {
		b.Fatal(err)
	}
	a, c := net.Pipe()
	defer a.Close()
	defer c.Close()
	link := &responseLink{a, make(chan packet, 64)}
	go link.forward()
	server, err := sftp.NewServer(link, sftp.ReadOnly())
	if err != nil {
		b.Fatal(err)
	}
	defer server.Close()
	go func() {
		_ = server.Serve()
		close(link.queue)
	}()
	client, err := sftp.NewClientPipe(c, c, sftp.MaxConcurrentRequestsPerFile(8))
	if err != nil {
		b.Fatal(err)
	}
	defer client.Close()
	for _, mode := range []string{"32KiB", "256KiB"} {
		b.Run(mode, func(b *testing.B) {
			b.SetBytes(size)
			for b.Loop() {
				err := Download(client, name, func(info FileInfo, r io.Reader) error {
					if mode == "32KiB" {
						r = struct{ io.Reader }{r}
					}
					n, err := io.Copy(struct{ io.Writer }{io.Discard}, r)
					if n != size {
						b.Fatal(n)
					}
					return err
				})
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
