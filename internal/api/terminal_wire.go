package api

import (
	"context"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/klauspost/compress/zstd"
)

const (
	terminalFrame = 32 << 10
	outputCodec   = "zstd-v1"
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
	quality atomic.Pointer[linkSample]
	mu      sync.Mutex
	encoder *zstd.Encoder
	scratch []byte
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
	if err := sendControl(ctx, w.ws, map[string]string{"type": "codec", "name": outputCodec}); err != nil {
		return err
	}
	w.encoder = enc
	w.scratch = make([]byte, 2, 2+enc.MaxEncodedSize(terminalFrame))
	return nil
}

// Big-endian uncompressed size followed by exactly that many raw bytes or
// a shorter, independent zstd frame. Small interactive echoes skip compression.
func (w *terminalWire) frame(data []byte) []byte {
	if w.encoder == nil {
		return data
	}
	binary.BigEndian.PutUint16(w.scratch, uint16(len(data)))
	if len(data) >= 512 {
		packed := w.encoder.EncodeAll(data, w.scratch[:2])
		if len(packed) <= len(data)-len(data)/8 {
			return packed
		}
	}
	return append(w.scratch[:2], data...)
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
	if w.encoder != nil {
		clear(w.scratch[:2+w.encoder.MaxEncodedSize(len(data))])
	}
	return err
}

// Samples are for the browser ↔ Portal hop only. TCP retransmissions, queueing
// and actual changes in path latency are indistinguishable to WebSocket.
type linkSample struct {
	rtt, jitter time.Duration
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
		w.quality.Store(sample)
		ms := max(1, elapsed.Milliseconds())
		record.latency.Store(ms)
		if sendControl(ctx, w.ws, map[string]any{
			"type": "latency", "ms": ms, "rtt": max(1, sample.rtt.Milliseconds()), "jitter": sample.jitter.Milliseconds(),
		}) != nil {
			cancel()
			return
		}
		if sample.rtt >= 200*time.Millisecond || sample.jitter >= 80*time.Millisecond {
			timer.Reset(4 * time.Second)
		} else {
			timer.Reset(8 * time.Second)
		}
	}
}
