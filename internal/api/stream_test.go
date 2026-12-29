package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

func TestTerminalStreamResumesAtReceivedOffset(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	s := &streamOutput{ctx: ctx}
	msg := bytes.Repeat([]byte{0xab}, terminalWindow-6)
	if n, err := s.Write(msg); err != nil || n != len(msg) {
		t.Fatal(n, err)
	}
	if s.acknowledge(1) || s.contains(1) {
		t.Fatal("not sent yet")
	}
	b := make([]byte, terminalWindow)
	if n, _, err := s.read(ctx, 0, b); err != nil || n != len(msg) || !bytes.Equal(b[:n], msg) {
		t.Fatal(n, err)
	}
	// The browser parsed most bytes but the acknowledgement for the last
	// portion was lost. Resume after bytes already received, not after ACK.
	if !s.acknowledge(len(msg) - 17) {
		t.Fatal("ack failed")
	}
	if !s.contains(uint64(len(msg))) || s.contains(0) {
		t.Fatal("resume range")
	}
	extra := []byte("SSH-中文-output")
	if _, err := s.Write(extra); err != nil {
		t.Fatal(err)
	}
	n, _, err := s.read(ctx, uint64(len(msg)), b)
	if err != nil || !bytes.Equal(b[:n], extra) {
		t.Fatal("wrapped output", n, err)
	}
	if !s.acknowledge(len(msg)+n) || s.acknowledge(1) {
		t.Fatal("non-monotonic")
	}
	if !bytes.Equal(s.ring, make([]byte, terminalWindow)) {
		t.Fatal("acknowledged bytes retained")
	}
	s.finish(42)
	if _, code, err := s.read(ctx, uint64(len(msg)+n), b); code != 42 || !errors.Is(err, io.EOF) {
		t.Fatal(code, err)
	}
	s.clear()
}

func TestDetachedBackpressureIsBounded(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	s := &streamOutput{ctx: ctx}
	defer s.clear()
	if _, err := s.Write(make([]byte, terminalWindow)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := s.Write([]byte("next")); done <- err }()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked on revoked session")
	}
}
