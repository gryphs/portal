package linux

import (
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unicode/utf8"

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
func delayedSFTP(b *testing.B, data []byte) (*sftp.Client, string) {
	b.Helper()
	name := filepath.Join(b.TempDir(), "file.bin")
	if err := os.WriteFile(name, data, 0600); err != nil {
		b.Fatal(err)
	}
	a, c := net.Pipe()
	b.Cleanup(func() { a.Close(); c.Close() })
	link := &responseLink{a, make(chan packet, 64)}
	go link.forward()
	server, err := sftp.NewServer(link, sftp.ReadOnly())
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { server.Close() })
	go func() {
		_ = server.Serve()
		close(link.queue)
	}()
	client, err := sftp.NewClientPipe(c, c, sftp.MaxConcurrentRequestsPerFile(8))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { client.Close() })
	return client, name
}

func BenchmarkSFTPDownload(b *testing.B) {
	const size = 2 << 20
	client, name := delayedSFTP(b, make([]byte, size))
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

func BenchmarkSFTPText(b *testing.B) {
	data := bytes.Repeat([]byte{'x'}, MaxEdit)
	client, name := delayedSFTP(b, data)
	// Compare the previous grow-as-you-read strategy under the exact same
	// round-trip delay, metadata checks, text validation and digest.
	grow := func(c *sftp.Client, p string) (TextFile, error) {
		f, info, err := openRegular(c, p, MaxEdit)
		if err != nil {
			return TextFile{}, err
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, MaxEdit+1))
		if err != nil || int64(len(data)) != info.Size || bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
			return TextFile{}, ErrFormat
		}
		return TextFile{FileInfo: info, Content: string(data), Digest: digest(data)}, nil
	}
	for _, mode := range []struct {
		name string
		read func(*sftp.Client, string) (TextFile, error)
	}{{"grow", grow}, {"sized", ReadText}} {
		b.Run(mode.name, func(b *testing.B) {
			want := digest(data)
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				file, err := mode.read(client, name)
				if err != nil || file.Digest != want || len(file.Content) != len(data) {
					b.Fatal(err)
				}
			}
		})
	}
}
