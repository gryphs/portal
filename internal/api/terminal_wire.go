package api

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/klauspost/compress/zstd"

	"portal/internal/transport"
)

const (
	terminalFrame = 32 << 10
	outputCodec   = "zstd-v1"
	packedPrefix  = 0xff
	// A browser can abandon a stalled transport without closing the PTY.
	// This is meaningful only on a connection with a recovery capability.
	statusReattach websocket.StatusCode = 4001
)

// Each EncodeAll is a complete, checksummed frame. No history crosses PTY
// writes, reconnects or sessions. Bound the total number of compression jobs
// even when all terminals are printing at once.
var terminalEncoder = sync.OnceValues(func() (*zstd.Encoder, error) {
	return zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest),
		zstd.WithWindowSize(terminalFrame), zstd.WithLowerEncoderMem(true),
		zstd.WithEncoderConcurrency(4))
})

// The codec starts only after the browser has actually initialized its WASM
// worker. The text reply is an ordered boundary, including when stdout and
// stderr are concurrent writers. Input and control messages never use it.
type terminalWire struct {
	ws      *websocket.Conn
	tcp     func() (transport.TCPDelta, bool)
	quality atomic.Pointer[linkSample]
	mu      sync.Mutex
	encoder *zstd.Encoder
	scratch []byte
}

func (s *Server) terminalWire(q *request, ws *websocket.Conn) *terminalWire {
	return &terminalWire{ws: ws, tcp: s.cfg.Ingress.TCPFeedback(q.r)}
}

func (w *terminalWire) enable(ctx context.Context) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.encoder != nil {
		return errInput
	}
	enc, err := terminalEncoder()
	if err != nil {
		return err
	}
	if err := w.control(ctx, map[string]string{"type": "codec", "name": outputCodec}); err != nil {
		return err
	}
	w.encoder = enc
	w.scratch = make([]byte, 3, 3+enc.MaxEncodedSize(terminalFrame))
	return nil
}

// Ordinary echoes are byte-for-byte unchanged. FF + uint16be(raw length) +
// zstd marks a compressed block. FF FF escapes a literal initial FF, which
// is unambiguous because the maximum block length is 0x8000.
func (w *terminalWire) frame(data []byte) []byte {
	if w.encoder == nil {
		return data
	}
	if len(data) >= 512 {
		w.scratch[0] = packedPrefix
		binary.BigEndian.PutUint16(w.scratch[1:], uint16(len(data)))
		packed := w.encoder.EncodeAll(data, w.scratch[:3])
		if len(packed) <= len(data)-len(data)/8 {
			return packed
		}
	}
	if data[0] == packedPrefix {
		w.scratch[0] = packedPrefix
		return append(w.scratch[:1], data...)
	}
	return data
}

func (w *terminalWire) write(ctx context.Context, data []byte) error {
	if len(data) == 0 || len(data) > terminalFrame {
		return errInput
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	frame := w.frame(data)
	write, cancel := context.WithTimeout(ctx, w.quality.Load().timeout())
	err := w.ws.Write(write, websocket.MessageBinary, frame)
	cancel()
	if w.encoder != nil && (len(data) >= 512 || data[0] == packedPrefix) {
		clear(w.scratch[:3+w.encoder.MaxEncodedSize(len(data))])
	}
	return err
}

// The WebSocket RTT includes queueing and retransmission delays. Only direct
// connections on supported kernels have separate TCP feedback.
type linkSample struct {
	rtt, jitter time.Duration
	congested   bool
}

func (s *linkSample) next(elapsed time.Duration) *linkSample {
	if s == nil {
		return &linkSample{rtt: elapsed}
	}
	return &linkSample{
		rtt:    s.rtt + (elapsed-s.rtt)/8,
		jitter: s.jitter + ((elapsed-s.rtt).Abs()-s.jitter)/4,
	}
}

func (s *linkSample) timeout() time.Duration {
	if s == nil {
		return 12 * time.Second
	}
	return min(24*time.Second, 12*time.Second+4*(s.rtt+s.jitter))
}

func (w *terminalWire) control(ctx context.Context, value any) error {
	write, cancel := context.WithTimeout(ctx, w.quality.Load().timeout())
	defer cancel()
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return w.ws.Write(write, websocket.MessageText, b)
}

func (w *terminalWire) keep(ctx context.Context, cancel context.CancelFunc, record *activeTerminal) {
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		prev := w.quality.Load()
		ping, stop := context.WithTimeout(ctx, prev.timeout())
		start := time.Now()
		err := w.ws.Ping(ping)
		elapsed := time.Since(start)
		stop()
		if err != nil {
			cancel()
			return
		}
		sample := prev.next(elapsed)
		ms := max(1, elapsed.Milliseconds())
		message := map[string]any{
			"type": "latency", "ms": ms, "rtt": max(1, sample.rtt.Milliseconds()), "jitter": sample.jitter.Milliseconds(),
		}
		if w.tcp != nil {
			if delta, ok := w.tcp(); ok {
				sample.congested = delta.FrequentRetries()
				message["retransmits"] = delta.Retransmits
				message["congested"] = sample.congested
			}
		}
		w.quality.Store(sample)
		record.latency.Store(ms)
		if w.control(ctx, message) != nil {
			cancel()
			return
		}
		if sample.congested || sample.rtt >= 200*time.Millisecond || sample.jitter >= 80*time.Millisecond {
			timer.Reset(4 * time.Second)
		} else {
			timer.Reset(8 * time.Second)
		}
	}
}
