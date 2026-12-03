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
	"os"
	"os/signal"
	"syscall"

	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/auth"
	"xmppd/internal/c2s"
	"xmppd/internal/certs"
	"xmppd/internal/config"
	"xmppd/internal/storage"
)

func main() {
	cfgPath := flag.String("config", "/etc/xmppd/xmppd.toml", "bootstrap configuration file")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: xmppd [-config FILE] [serve | migrate | init -domain D | config import -f FILE | config export [-redact]]\n")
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
	case "serve", "migrate", "init", "config":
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
		return fmt.Errorf("stored config version %d is invalid: %w (roll back with the break-glass CLI)", version, err)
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
	reloadCertsOnHUP(ctx, cs)

	authn := &auth.LDAP{Config: holder, Secrets: sealer}
	srv := c2s.New(holder, cs, authn, storage.NewRosterStore(pool), slog.Default())
	return srv.ListenAndServe(ctx)
}

// reloadCertsOnHUP re-reads certificate files on SIGHUP.
func reloadCertsOnHUP(ctx context.Context, cs *certs.Store) {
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
		redact := fs.Bool("redact", false, "replace secrets with \"redacted\"")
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
		if err := rt.SealSecrets(sealer); err != nil {
			return err
		}
		cur, prev, err := store.Active(ctx)
		if err != nil && !errors.Is(err, storage.ErrNoConfig) {
			return err
		}
		if prev != nil {
			rt.CarryOverSecrets(prev)
		}
		v, err := store.Put(ctx, &rt, cur, storage.Actor{Subject: "cli"}, *comment)
		if err != nil {
			return err
		}
		slog.Info("imported configuration; restart a running server to apply it until the admin API lands", "version", v)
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
