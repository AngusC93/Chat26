// Command xmppd is a low-latency XMPP server.
//
//	xmppd [-config FILE] serve                     run the server (default)
//	xmppd [-config FILE] migrate                   apply database migrations and exit
//	xmppd [-config FILE] init -domain DOMAIN       store a default runtime config (first run only)
//	xmppd [-config FILE] config import -f FILE     replace the runtime config from a JSON file
//	xmppd [-config FILE] config export [-redact]   print the active runtime config as JSON
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/admin"
	"xmppd/internal/admin/ui"
	"xmppd/internal/auth"
	"xmppd/internal/c2s"
	"xmppd/internal/certs"
	"xmppd/internal/chat"
	chatui "xmppd/internal/chat/ui"
	"xmppd/internal/component"
	"xmppd/internal/config"
	"xmppd/internal/directory"
	"xmppd/internal/limits"
	"xmppd/internal/relay"
	"xmppd/internal/roster"
	"xmppd/internal/s2s"
	"xmppd/internal/storage"
	"xmppd/internal/upload"
)

func main() {
	cfgPath := flag.String("config", "/etc/xmppd/xmppd.toml", "bootstrap configuration file")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: xmppd [-config FILE] [serve | migrate | init -domain D | config import -f FILE | config export [-redact] |\n\tadmin login -reason TEXT [-role R] | admin versions | admin rollback -to N]\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	cmd, args := "serve", flag.Args()
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, *cfgPath, cmd, args); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, cfgPath, cmd string, args []string) error {
	boot, err := config.LoadBootstrap(cfgPath)
	if err != nil {
		return err
	}
	slog.SetDefault(newLogger(boot.Log))

	switch cmd {
	case "serve", "migrate", "init", "config", "admin":
	default:
		return fmt.Errorf("unknown command %q", cmd)
	}

	pool, err := openDB(ctx, boot)
	if err != nil {
		return err
	}
	defer pool.Close()

	applied, err := storage.Migrate(ctx, pool)
	if err != nil {
		return err
	}
	for _, m := range applied {
		slog.Info("applied migration", "name", m)
	}
	store := storage.NewConfigStore(pool)

	switch cmd {
	case "migrate":
		return nil
	case "init":
		return initConfig(ctx, store, args)
	case "config":
		return configCmd(ctx, boot, store, args)
	case "admin":
		return adminCmd(ctx, boot, store, storage.NewAdminSessionStore(pool), args)
	}
	return serve(ctx, boot, pool, store)
}

func serve(ctx context.Context, boot *config.Bootstrap, pool *pgxpool.Pool, store *storage.ConfigStore) error {
	sealer, err := config.LoadSealer(boot.Secrets.KeyFile)
	if err != nil {
		return fmt.Errorf("secrets key: %w", err)
	}
	version, rt, err := store.Active(ctx)
	if errors.Is(err, storage.ErrNoConfig) {
		return errors.New("no runtime configuration stored yet; run `xmppd init -domain example.com` first")
	}
	if err != nil {
		return err
	}
	holder, err := config.NewHolder(version, rt)
	if err != nil {
		return fmt.Errorf("stored config version %d is invalid: %w (roll back with `xmppd admin rollback` if [break_glass] is enabled, or restore the config_versions table)", version, err)
	}
	slog.Info("configuration loaded", "version", version, "domains", rt.Server.Domains)

	var sources []certs.Source
	for _, c := range rt.TLS.Certificates {
		sources = append(sources, certs.Source{CertFile: c.CertFile, KeyFile: c.KeyFile})
	}
	cs, err := certs.NewStore(sources)
	if err != nil {
		return fmt.Errorf("tls: %w (configure tls.certificates)", err)
	}
	for _, d := range rt.Server.Domains {
		if !cs.Covers(d) {
			slog.Warn("no certificate covers domain; clients will reject the connection", "domain", d)
		}
	}

	authn := &auth.LDAP{Config: holder, Secrets: sealer}
	dir := &directory.Directory{}
	srv := c2s.New(holder, cs, authn, roster.Merged{Store: storage.NewRosterStore(pool), Shared: dir}, slog.Default())
	srv.UserData, srv.Directory, srv.OfflineStore = storage.NewUserDataStore(pool), dir, storage.NewOfflineStore(pool)
	srv.PEP = storage.NewPEPStore(pool)
	srv.MUC.Store = storage.NewMUCStore(pool)
	srv.MAM.Store = storage.NewMAMStore(pool)
	if srv.Chat, err = chat.New(holder, chatui.FS()); err != nil {
		return fmt.Errorf("web chat client: %w", err)
	}
	srv.FAST, srv.FASTKey = storage.NewFASTStore(pool), sealer.Derive("fast-tokens")
	srv.Components = &component.Service{Config: holder, Sealer: sealer, Router: srv.Router,
		Log: slog.Default().With("component", "components")}
	srv.Bans, srv.Reports = &limits.Bans{Store: storage.NewBanStore(pool)}, storage.NewReportStore(pool)
	if err := srv.Bans.Load(ctx); err != nil {
		return fmt.Errorf("loading bans: %w", err)
	}
	auditStore := storage.NewAuditStore(pool)
	srv.Audit = func(actor, action, target string, details map[string]any) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := auditStore.Record(ctx, storage.Actor{Subject: "xmpp:" + actor, Name: actor}, action, target, details); err != nil {
			slog.Error("recording audit entry", "action", action, "err", err)
		}
	}
	if err := srv.MUC.Load(ctx); err != nil {
		return fmt.Errorf("loading rooms: %w", err)
	}
	srv.Upload = upload.New(holder, storage.NewUploadStore(pool), uploadBaseURL(holder), slog.Default().With("component", "upload"))
	syncer := &directory.Syncer{Dir: dir, Source: authn, Config: holder, Log: slog.Default().With("component", "directory"),
		OnChange: func(ch directory.Changes) {
			for _, l := range ch.Removed {
				srv.Removed(l)
			}
			for owner, contacts := range ch.Shared {
				bare := owner + "@" + ch.New.Domain
				jids := make([]string, len(contacts))
				for i, c := range contacts {
					jids[i] = c + "@" + ch.New.Domain
				}
				srv.SharedChanged(bare, jids)
			}
		}}
	go syncer.Run(ctx)
	fed, err := s2s.New(holder, cs, srv.Router, slog.Default())
	if err != nil {
		return fmt.Errorf("federation: %w", err)
	}
	fed.Bans = srv.Bans
	srv.Relay = &relay.Service{Config: holder, Resolver: fed.Resolver, Audit: srv.Audit,
		Log: slog.Default().With("component", "relay")}

	holder.OnChange(func(old, cur *config.Snapshot) {
		var paths []string
		for _, c := range config.Diff(old.Runtime, cur.Runtime) {
			paths = append(paths, c.Path)
		}
		slog.Info("configuration applied", "version", cur.Version, "changed", paths, "pending_restart", cur.PendingRestart)
		for _, p := range paths {
			if strings.HasPrefix(p, "ldap.") || strings.HasPrefix(p, "server.domains") {
				syncer.Trigger(true)
				break
			}
		}
	})
	// Apply versions activated anywhere: the admin API, the CLI, or another process.
	go store.Watch(ctx, func(id int64) {
		if id <= holder.Load().Version {
			return
		}
		rt, err := store.Get(ctx, id)
		if err == nil {
			_, err = holder.Apply(id, rt)
		}
		if err != nil && !errors.Is(err, config.ErrStale) {
			slog.Error("could not apply configuration version", "version", id, "err", err)
		}
	}, func(err error) { slog.Warn("configuration watch interrupted; reconnecting", "err", err) })

	reloadCertsOnHUP(ctx, cs, fed)

	stats := admin.NewCollector(admin.Sources{
		Ingress: &srv.Metrics.Ingress, Egress: &srv.Metrics.Egress, Sessions: &srv.Metrics.Sessions,
		Logins: &srv.Metrics.Logins, AuthFailures: &srv.Metrics.Failures, Dropped: &srv.Router.Dropped,
		Resumed: &srv.Metrics.Resumed, PushSent: &srv.Metrics.PushSent, Relay: &srv.Relay.Metrics, Federation: &fed.Metrics, Transfer: srv.TransferFilter, Upload: srv.Upload,
	}, holder, pool, admin.DefaultChecks(pool, authn, cs, holder))
	go stats.Run(ctx)

	adm, err := admin.New(ctx, admin.Options{
		Boot: boot, Config: holder, Store: store, Audit: auditStore,
		Sessions: storage.NewAdminSessionStore(pool), Sealer: sealer, Pool: pool, Certs: cs, LDAP: authn,
		Directory: syncer, DirectoryData: dir, Rooms: srv.MUC, XMPP: srv, Bans: srv.Bans, Reports: srv.Reports,
		Federation: fed, Stats: stats, Log: slog.Default(), UI: ui.FS(),
	})
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	services := []func(context.Context) error{adm.ListenAndServe, srv.ListenAndServe, fed.ListenAndServe, srv.Components.ListenAndServe}
	errc := make(chan error, len(services))
	for _, run := range services {
		go func() { errc <- run(ctx) }()
	}
	err = <-errc
	cancel() // one stopped: stop the others
	for range len(services) - 1 {
		if err2 := <-errc; err == nil {
			err = err2
		}
	}
	return err
}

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

func initConfig(ctx context.Context, store *storage.ConfigStore, args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	domain := fs.String("domain", "", "XMPP domain to serve")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *domain == "" {
		return errors.New("init: -domain is required")
	}
	if _, _, err := store.Active(ctx); err == nil {
		return errors.New("init: a configuration already exists; change it through the admin API")
	} else if !errors.Is(err, storage.ErrNoConfig) {
		return err
	}
	v, err := store.Put(ctx, config.Defaults(*domain), 0, storage.Actor{Subject: "bootstrap"}, "initial defaults")
	if err != nil {
		return err
	}
	slog.Info("stored initial configuration", "version", v, "domain", *domain)
	return nil
}

func configCmd(ctx context.Context, boot *config.Bootstrap, store *storage.ConfigStore, args []string) error {
	if len(args) == 0 {
		return errors.New("config: expected import or export")
	}
	switch args[0] {
	case "export":
		fs := flag.NewFlagSet("export", flag.ContinueOnError)
		redact := fs.Bool("redact", false, "replace secrets with {\"set\": true}; importing the result keeps them")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		v, rt, err := store.Active(ctx)
		if err != nil {
			return err
		}
		if *redact {
			rt.RedactSecrets()
		}
		fmt.Fprintf(os.Stderr, "# active version %d\n", v)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rt)

	case "import":
		fs := flag.NewFlagSet("import", flag.ContinueOnError)
		file := fs.String("f", "", "JSON file with the full runtime config; secrets may be given as {\"plain\": \"...\"}")
		comment := fs.String("comment", "imported from file", "change comment for the audit log")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		f, err := os.Open(*file)
		if err != nil {
			return err
		}
		defer f.Close()
		dec := json.NewDecoder(f)
		dec.DisallowUnknownFields()
		var rt config.Runtime
		if err := dec.Decode(&rt); err != nil {
			return fmt.Errorf("%s: %w", *file, err)
		}
		sealer, err := config.LoadSealer(boot.Secrets.KeyFile)
		if err != nil {
			return err
		}
		cur, prev, err := store.Active(ctx)
		if err != nil && !errors.Is(err, storage.ErrNoConfig) {
			return err
		}
		if err := rt.ResolveSecrets(prev, sealer); err != nil {
			return err
		}
		v, err := store.Put(ctx, &rt, cur, storage.Actor{Subject: "cli"}, *comment)
		if err != nil {
			return err
		}
		slog.Info("imported configuration; a running server applies it now (restart-only settings need a restart)", "version", v)
		return nil
	}
	return fmt.Errorf("config: unknown subcommand %q", args[0])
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
