// Command xmppd (installed as chat26) is a low-latency XMPP server.
//
//	chat26 [-config FILE] serve                     run the server (default)
//	chat26 [-config FILE] migrate                   apply database migrations and exit
//	chat26 [-config FILE] init -domain DOMAIN       store a default runtime config (first run only)
//	chat26 [-config FILE] config import -f FILE     replace the runtime config from a JSON file
//	chat26 [-config FILE] config export [-redact]   print the active runtime config as JSON
//	chat26 [-config FILE] audit verify              check the audit log's hash chain
//
// It runs in FIPS 140-3 mode (fips140=on): crypto/tls then negotiates only
// approved versions, ciphers and curves, and the approved algorithms run in
// the Go Cryptographic Module. Release builds also pin the module to a
// validated snapshot with GOFIPS140 (Makefile, Dockerfile). Non-approved
// algorithms the XMPP protocols require as identifiers (SHA-1 in entity
// capabilities and avatar ids) still work in this mode; fips140=only would
// refuse them. See docs/security-compliance.md.
//
//go:debug fips140=on
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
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
	cfgPath := flag.String("config", "/etc/chat26/chat26.toml", "bootstrap configuration file")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: chat26 [-config FILE] [serve | migrate | init -domain D | config import -f FILE | config export [-redact] |\n\tadmin login -reason TEXT [-role R] | admin versions | admin rollback -to N | audit verify | secrets rotate | data seal | licence show]\n")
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
	if boot.TLS.RequireP384 {
		certs.CurvePreferences = certs.P384Only
	}

	switch cmd {
	case "serve", "migrate", "init", "config", "admin", "audit", "secrets", "data", "licence":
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
	case "audit":
		return auditCmd(ctx, storage.NewAuditStore(pool), args)
	case "secrets":
		return secretsCmd(ctx, boot, pool, store, args)
	case "data":
		return dataCmd(ctx, boot, pool, store, args)
	case "licence":
		return licenceCmd(ctx, boot, pool, store, args)
	}
	return serve(ctx, boot, pool, store)
}

func serve(ctx context.Context, boot *config.Bootstrap, pool *pgxpool.Pool, store *storage.ConfigStore) error {
	sealer, err := config.LoadSealers(boot.Secrets)
	if err != nil {
		return fmt.Errorf("secrets key: %w", err)
	}
	version, rt, err := store.Active(ctx)
	if errors.Is(err, storage.ErrNoConfig) {
		return errors.New("no runtime configuration stored yet; run `chat26 init -domain example.com` first")
	}
	if err != nil {
		return err
	}
	holder, err := config.NewHolder(version, rt)
	if err != nil {
		return fmt.Errorf("stored config version %d is invalid: %w (roll back with `chat26 admin rollback` if [break_glass] is enabled, or restore the config_versions table)", version, err)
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

	// Users' data is sealed at rest (ISM-1080) under keys derived from the
	// secrets key; rows and files written before that are still read.
	dc, err := storage.NewCipher(sealer)
	if err != nil {
		return err
	}
	fileKeys, err := upload.NewFileKeys(sealer)
	if err != nil {
		return err
	}
	rosterStore, userData, offlineStore := storage.NewRosterStore(pool), storage.NewUserDataStore(pool), storage.NewOfflineStore(pool)
	pepStore, mamStore := storage.NewPEPStore(pool), storage.NewMAMStore(pool)
	rosterStore.Cipher, userData.Cipher, offlineStore.Cipher, pepStore.Cipher, mamStore.Cipher = dc, dc, dc, dc, dc

	authn := &auth.LDAP{Config: holder, Secrets: sealer}
	dir := &directory.Directory{}
	srv := c2s.New(holder, cs, authn, roster.Merged{Store: rosterStore, Shared: dir}, slog.Default())
	srv.Sealer = sealer
	srv.UserData, srv.Directory, srv.OfflineStore = userData, dir, offlineStore
	srv.PEP = pepStore
	mucStore := storage.NewMUCStore(pool)
	mucStore.Cipher = dc
	srv.MUC.Store = mucStore
	srv.MAM.Store = mamStore
	if srv.Chat, err = chat.New(holder, chatui.FS()); err != nil {
		return fmt.Errorf("web chat client: %w", err)
	}
	srv.FAST, srv.FASTKey = storage.NewFASTStore(pool), sealer.Derive("fast-tokens")
	if p := sealer.Previous(); p != nil {
		// Tokens issued before the key rotation keep working until they expire.
		srv.FASTPrevKey = p.Derive("fast-tokens")
	}
	srv.Components = &component.Service{Config: holder, Sealer: sealer, Router: srv.Router,
		Refused: boot.Security.RefuseComponents, Log: slog.Default().With("component", "components")}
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
	uploadStore := storage.NewUploadStore(pool)
	uploadStore.Cipher = dc
	srv.Upload = upload.New(holder, uploadStore, uploadBaseURL(holder), slog.Default().With("component", "upload"))
	srv.Upload.Keys = fileKeys
	srv.Upload.Protected = srv.DownloadProtected
	syncer := &directory.Syncer{Dir: dir, Source: authn, Config: holder, Log: slog.Default().With("component", "directory"),
		OnChange: func(ch directory.Changes) {
			for _, l := range ch.Removed {
				srv.Removed(l)
			}
			for _, l := range ch.PasswordChanged {
				srv.PasswordChanged(l)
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
	lic := newLicence(boot, pool, holder, dir)
	if err := lic.Load(ctx); err != nil {
		return err
	}
	srv.Licence = lic
	go watchLicence(ctx, lic)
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

	adminSessions := storage.NewAdminSessionStore(pool)
	adminSessions.Cipher = dc
	adm, err := admin.New(ctx, admin.Options{
		Boot: boot, Config: holder, Store: store, Audit: auditStore,
		Sessions: adminSessions, Sealer: sealer, Pool: pool, Certs: cs, LDAP: authn,
		Directory: syncer, DirectoryData: dir, Rooms: srv.MUC, XMPP: srv, Bans: srv.Bans, Reports: srv.Reports,
		Federation: fed, Stats: stats, Licence: lic, Log: slog.Default(), UI: ui.FS(),
	})
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ret := &retention{Config: holder, Uploads: srv.Upload, Offline: srv.OfflineStore.(*storage.OfflineStore),
		Reports: srv.Reports.(*storage.ReportStore), Log: slog.Default().With("component", "retention")}
	services := []func(context.Context) error{adm.ListenAndServe, srv.ListenAndServe, fed.ListenAndServe, srv.Components.ListenAndServe, ret.run}
	errc := make(chan error, len(services))
	for _, run := range services {
		go func() { errc <- run(ctx) }()
	}
	err = <-errc
	if err != nil {
		// Say so now: the others take a while to drain (a port in use would
		// otherwise look like a server that started without its listeners).
		slog.Error("a service failed; stopping", "err", err)
	}
	cancel() // one stopped: stop the others
	for range len(services) - 1 {
		if err2 := <-errc; err == nil {
			err = err2
		}
	}
	return err
}
