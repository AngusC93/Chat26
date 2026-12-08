package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/jackc/pgx/v5"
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
	// Audit entries record which host wrote them (migration 0016), and
	// Postgres's own log names it as the application (ISM-0585).
	host := logHost(boot.Log)
	pc.ConnConfig.RuntimeParams["xmppd.host"] = host
	if _, set := pc.ConnConfig.RuntimeParams["application_name"]; !set {
		pc.ConnConfig.RuntimeParams["application_name"] = "chat26@" + host
	}
	secureDBTLS(pc.ConnConfig)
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

// secureDBTLS holds database TLS (from sslmode in the DSN) to the same
// settings as every other connection: TLS 1.3 and the approved curves
// (ISM-1139, 1761, 1781). A connection off this host without TLS is
// allowed, as the DSN asks, but logged: use sslmode=verify-full.
func secureDBTLS(cc *pgx.ConnConfig) {
	tighten := func(t *tls.Config) {
		if t != nil {
			t.MinVersion, t.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
			t.CurvePreferences = certs.CurvePreferences
		}
	}
	tighten(cc.TLSConfig)
	for _, f := range cc.Fallbacks {
		tighten(f.TLSConfig)
	}
	if cc.TLSConfig == nil && !localDBHost(cc.Host) {
		slog.Warn("the database connection is not encrypted; set sslmode=verify-full in the DSN", "db_host", cc.Host)
	}
}

// localDBHost reports whether host is a Unix socket or a loopback address.
func localDBHost(host string) bool {
	if strings.HasPrefix(host, "/") || host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// logHost names this server in log lines and audit entries (ISM-0585):
// log.host, or the machine's host name.
func logHost(l config.LogBootstrap) string {
	if l.Host != "" {
		return l.Host
	}
	if h, err := os.Hostname(); err == nil {
		return h
	}
	return ""
}

func newLogger(l config.LogBootstrap) *slog.Logger {
	var level slog.Level
	_ = level.UnmarshalText([]byte(l.Level))
	opts := &slog.HandlerOptions{Level: level, ReplaceAttr: utcTime}
	var h slog.Handler = slog.NewJSONHandler(os.Stderr, opts)
	if l.Format == "text" {
		h = slog.NewTextHandler(os.Stderr, opts)
	}
	lg := slog.New(h)
	if host := logHost(l); host != "" {
		lg = lg.With("host", host)
	}
	return lg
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

// utcTime writes log times in UTC whatever the host's zone (ISM-0988), so
// lines from several servers and the audit log line up.
func utcTime(groups []string, a slog.Attr) slog.Attr {
	if len(groups) == 0 && a.Key == slog.TimeKey && a.Value.Kind() == slog.KindTime {
		a.Value = slog.TimeValue(a.Value.Time().UTC())
	}
	return a
}
