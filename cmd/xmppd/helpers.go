package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/certs"
	"xmppd/internal/config"
	"xmppd/internal/s2s"
)

// Helpers for serve: database, logging, certificate reloads, upload URL.

// reloadCertsOnHUP re-reads certificate files, and the CAs trusted for
// federation, on SIGHUP.
func reloadCertsOnHUP(ctx context.Context, cs *certs.Store, fed *s2s.Server) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				if err := cs.Reload(); err != nil {
					slog.Error("certificate reload failed; keeping current certificates", "err", err)
				} else {
					slog.Info("certificates reloaded")
				}
				if err := fed.ReloadTrust(); err != nil {
					slog.Error("reloading the CAs trusted for federation failed; keeping the current ones", "err", err)
				}
			}
		}
	}()
}

func openDB(ctx context.Context, boot *config.Bootstrap) (*pgxpool.Pool, error) {
	dsn, err := boot.DatabaseDSN()
	if err != nil {
		return nil, fmt.Errorf("database dsn: %w", err)
	}
	pc, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("database dsn: %w", err)
	}
	pc.MaxConns = boot.Database.MaxConns
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("database: %w", err)
	}
	return pool, nil
}

func newLogger(l config.LogBootstrap) *slog.Logger {
	var level slog.Level
	_ = level.UnmarshalText([]byte(l.Level))
	opts := &slog.HandlerOptions{Level: level}
	if l.Format == "text" {
		return slog.New(slog.NewTextHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, opts))
}

// uploadBaseURL is file_transfer.public_url, or https://<first domain>:<HTTPS port>.
func uploadBaseURL(h *config.Holder) string {
	rt := h.Load()
	if rt.FileTransfer.PublicURL != "" {
		return rt.FileTransfer.PublicURL
	}
	host := "localhost"
	if len(rt.Server.Domains) > 0 {
		host = rt.Server.Domains[0]
	}
	if _, port, err := net.SplitHostPort(h.Started().Server.Listeners.HTTPS); err == nil && port != "443" && port != "" {
		host = net.JoinHostPort(host, port)
	}
	return "https://" + host
}
