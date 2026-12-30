package api

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"
	"github.com/klauspost/compress/zstd"
)

func TestTerminalCodecAndResume(t *testing.T) {
	f, ws := protectedTest(t)
	// The initial prompt already arrived as plain PTY data. Only an explicit
	// opt-in can change the framing, and only on this WebSocket.
	if err := ws.Write(f.ctx, websocket.MessageText, []byte(`{"type":"codec","name":"zstd-v1"}`)); err != nil {
		t.Fatal(err)
	}
	kind, data, err := ws.Read(f.ctx)
	var boundary struct{ Type, Name string }
	if err != nil || kind != websocket.MessageText || json.Unmarshal(data, &boundary) != nil ||
		boundary.Type != "codec" || boundary.Name != outputCodec {
		t.Fatal("missing framing boundary", err)
	}
	d, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(terminalFrame))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	echo := func(b []byte, compressed bool) {
		t.Helper()
		if err := ws.Write(f.ctx, websocket.MessageBinary, b); err != nil {
			t.Fatal(err)
		}
		kind, frame, err := ws.Read(f.ctx)
		if err != nil || kind != websocket.MessageBinary {
			t.Fatal("missing binary frame", err)
		}
		raw := frame
		if compressed {
			if len(frame) < 4 || frame[0] != packedPrefix || int(binary.BigEndian.Uint16(frame[1:])) != len(b) || len(frame) >= len(b) {
				t.Fatal("expected compressed log output")
			}
			t.Logf("%d PTY bytes -> %d WSS payload bytes", len(b), len(frame))
			raw, err = d.DecodeAll(frame[3:], nil)
		} else if bytes.HasPrefix(frame, []byte{packedPrefix, packedPrefix}) {
			raw = frame[1:]
		}
		if err != nil || !bytes.Equal(raw, b) {
			t.Fatal("PTY bytes changed", err)
		}
		f.msg.Received += uint64(len(raw))
	}
	echo([]byte("界"), false)
	echo([]byte{0xff, 0x80, 0x00, 0x07}, false)
	noise := make([]byte, 4096)
	rand.Read(noise)
	echo(noise, false)
	var logs []byte
	for i := range 200 {
		logs = fmt.Appendf(logs, "12:%02d:%02d \x1b[32mapi-%02d\x1b[0m 服务在线 /jobs/%d 200 %dms\r\n", i/60, i%60, i%12, i, i*13%73)
	}
	echo(logs, true)
	if err := ws.Write(f.ctx, websocket.MessageText, fmt.Appendf(nil, `{"type":"ack","bytes":%d}`, f.msg.Received-uint64(len(logs)))); err != nil {
		t.Fatal(err)
	}
	// Lose the last ACK and switch back to a plain attachment. The resume
	// position includes decoded, not compressed, bytes.
	if err := ws.Close(statusReattach, ""); err != nil {
		t.Fatal(err)
	}
	f.detach(ws)
	next := f.ws(f.ctx, f.base, f.ticket("resume", f.msg), testURL, 101)
	defer next.CloseNow()
	f.ready(next, true)
	if err := next.Write(f.ctx, websocket.MessageBinary, []byte("resumed")); err != nil {
		t.Fatal(err)
	}
	f.receive(next, "resumed")
	f.detach(next)
	f.msg.Codec = outputCodec
	ws = f.ws(f.ctx, f.base, f.ticket("resume", f.msg), testURL, 101)
	defer ws.CloseNow()
	f.ready(ws, true)
	// No extra request is needed to compress the first resumed block.
	kind, data, err = ws.Read(f.ctx)
	boundary.Type, boundary.Name = "", ""
	if err != nil || kind != websocket.MessageText || json.Unmarshal(data, &boundary) != nil ||
		boundary.Type != "codec" || boundary.Name != outputCodec {
		t.Fatal("resume did not restore framing", err)
	}
	echo(logs, true)
	if err := ws.Write(f.ctx, websocket.MessageText, []byte(`{"type":"probe","seq":7}`)); err != nil {
		t.Fatal(err)
	}
	kind, data, err = ws.Read(f.ctx)
	var probe struct {
		Type string
		Seq  uint32
	}
	if err != nil || kind != websocket.MessageText || json.Unmarshal(data, &probe) != nil || probe.Type != "pong" || probe.Seq != 7 {
		t.Fatal("network probe did not stay on the control channel", err)
	}
}

func TestAdaptiveFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wire := &terminalWire{}
		wire.quality.Store(&linkSample{rtt: 700 * time.Millisecond})
		w := &outputWindow{flight: flight{wire: wire}}
		// Fill the window, then wait for one more frame. Even at 700 ms
		// baseline latency, prompt ACKs should open the window.
		for range 4 {
			if err := w.reserve(t.Context(), terminalFrame); err != nil {
				t.Fatal(err)
			}
		}
		done := make(chan error, 1)
		go func() { done <- w.reserve(t.Context(), terminalFrame) }()
		synctest.Wait()
		time.Sleep(750 * time.Millisecond)
		if !w.acknowledge(4*terminalFrame) || <-done != nil || w.flight.limit != 192<<10 {
			t.Fatal("stable path did not grow")
		}
		time.Sleep(2 * time.Second)
		if !w.acknowledge(terminalFrame) || w.flight.limit != 96<<10 {
			t.Fatal("stalled ACK did not reduce in-flight data")
		}
		sample := wire.quality.Load().next(3 * time.Second)
		if sample.jitter <= 0 || sample.timeout() <= wire.quality.Load().timeout() || sample.timeout() > 24*time.Second {
			t.Fatal("unstable heartbeat deadline")
		}
		wire.quality.Store(&linkSample{congested: true})
		w.flight.limit = terminalWindow
		if err := w.reserve(t.Context(), terminalFrame); err != nil || !w.acknowledge(terminalFrame) || w.flight.limit != 128<<10 {
			t.Fatal("TCP retries ignored")
		}
		wire.quality.Store(&linkSample{})
		w.flight.limit = terminalWindow
		if err := w.reserve(t.Context(), terminalFrame); err != nil {
			t.Fatal(err)
		}
		wire.quality.Store(&linkSample{congested: true})
		if w.flight.room(w.outstanding) != initialFlight-terminalFrame {
			t.Fatal("new retransmissions should limit sends before the next ACK")
		}
		time.Sleep(2 * time.Second)
		if !w.acknowledge(terminalFrame) || w.flight.limit != initialFlight {
			t.Fatal("late ACK bypassed the TCP retry limit")
		}
	})
}
