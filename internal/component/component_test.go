package component

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"xmppd/internal/config"
)

// [security] refuse_components keeps the listener closed even when the
// runtime configuration names one.
func TestRefusedListener(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	rt := config.Defaults("example.com")
	rt.Server.Listeners.Component = addr
	h, err := config.NewHolder(1, rt)
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Config: h, Refused: true, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.ListenAndServe(ctx) }()
	time.Sleep(100 * time.Millisecond)
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		c.Close()
		t.Fatal("component listener is open")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
