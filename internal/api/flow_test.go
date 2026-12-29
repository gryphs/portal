package api

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestTerminalWindow(t *testing.T) {
	w := &outputWindow{}
	if err := w.reserve(t.Context(), terminalWindow); err != nil {
		t.Fatal(err)
	}
	if w.acknowledge(-1) || w.acknowledge(terminalWindow+1) {
		t.Fatal("invalid acknowledgement accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := w.reserve(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Fatal("window not enforced")
	}
	done := make(chan error, 1)
	go func() { done <- w.reserve(t.Context(), 128) }()
	if !w.acknowledge(128) {
		t.Fatal("rejected valid acknowledgement")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("flow did not resume")
	}
}
