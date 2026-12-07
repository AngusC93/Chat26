package main

import (
	"context"
	"errors"
	"fmt"

	"xmppd/internal/config"
	"xmppd/internal/storage"
)

// secretsCmd: `xmppd secrets rotate` seals every stored configuration secret
// again under secrets.key_file, after a key rotation (ISM-0507; the steps
// are in docs/key-rotation.md). It needs secrets.previous_key_file, the key
// being retired, to open values sealed under it. Safe to run again.
func secretsCmd(ctx context.Context, boot *config.Bootstrap, store *storage.ConfigStore, args []string) error {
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
	fmt.Println("next: once FAST tokens issued before the rotation have expired (stream.fast_token_ttl), remove secrets.previous_key_file, restart, and destroy the old key")
	return nil
}
