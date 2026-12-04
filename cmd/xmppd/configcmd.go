package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"

	"xmppd/internal/config"
	"xmppd/internal/storage"
)

// Config subcommands: init, and config import, export and history.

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
