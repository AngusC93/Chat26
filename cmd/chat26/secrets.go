package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/config"
	"xmppd/internal/storage"
	"xmppd/internal/upload"
)

// dataCmd: `chat26 data seal` encrypts users' data stored before encryption
// at rest (ISM-1080): database rows and uploaded files. Safe to run again,
// and while the server is up.
func dataCmd(ctx context.Context, boot *config.Bootstrap, pool *pgxpool.Pool, store *storage.ConfigStore, args []string) error {
	if len(args) != 1 || args[0] != "seal" {
		return errors.New("data: expected seal")
	}
	sealer, err := config.LoadSealers(boot.Secrets)
	if err != nil {
		return fmt.Errorf("data seal: %w", err)
	}
	return sealUserData(ctx, sealer, pool, store)
}

// sealUserData seals rows and files not yet under sealer's current key.
func sealUserData(ctx context.Context, sealer *config.Sealer, pool *pgxpool.Pool, store *storage.ConfigStore) error {
	dc, err := storage.NewCipher(sealer)
	if err != nil {
		return err
	}
	rows, err := storage.SealData(ctx, pool, dc)
	for t, n := range rows {
		if n > 0 {
			fmt.Printf("sealed %d rows of %s under the current key\n", n, t)
		}
	}
	if err != nil {
		return err
	}
	_, rt, err := store.Active(ctx)
	if err != nil {
		return err
	}
	keys, err := upload.NewFileKeys(sealer)
	if err != nil {
		return err
	}
	meta := storage.NewUploadStore(pool)
	meta.Cipher = dc
	enc, rewrapped, err := upload.SealFiles(rt.FileTransfer.StoragePath, keys, func(id string) (int64, bool) {
		f, ok, err := meta.Get(ctx, id)
		return f.Size, ok && err == nil
	})
	fmt.Printf("uploads: encrypted %d files, rewrapped %d file keys\n", enc, rewrapped)
	return err
}

// secretsCmd: `chat26 secrets rotate` seals every stored configuration secret
// again under secrets.key_file, after a key rotation (ISM-0507; the steps
// are in docs/key-rotation.md). It needs secrets.previous_key_file, the key
// being retired, to open values sealed under it. Safe to run again.
func secretsCmd(ctx context.Context, boot *config.Bootstrap, pool *pgxpool.Pool, store *storage.ConfigStore, args []string) error {
	if len(args) != 1 || args[0] != "rotate" {
		return errors.New("secrets: expected rotate")
	}
	if boot.Secrets.PreviousKeyFile == "" {
		return errors.New("secrets rotate: set secrets.previous_key_file to the old key and secrets.key_file to the new one first (docs/key-rotation.md)")
	}
	sealer, err := config.LoadSealers(boot.Secrets)
	if err != nil {
		return fmt.Errorf("secrets rotate: %w", err)
	}
	res, err := store.Reseal(ctx, sealer, storage.Actor{Subject: "cli", Name: localUser()})
	if err != nil {
		return fmt.Errorf("secrets rotate: nothing changed: %w", err)
	}
	fmt.Printf("sealed %d secrets again in %d of %d configuration versions under the new key\n", res.Secrets, res.Changed, res.Versions)
	if err := sealUserData(ctx, sealer, pool, store); err != nil {
		return fmt.Errorf("secrets rotate: configuration done, user data not finished (run it again): %w", err)
	}
	fmt.Println("next: once FAST tokens issued before the rotation have expired (stream.fast_token_ttl), remove secrets.previous_key_file, restart, and destroy the old key")
	return nil
}
