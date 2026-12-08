package main

import (
	"context"
	"errors"
	"fmt"

	"xmppd/internal/storage"
)

// auditCmd checks the audit log: `chat26 audit verify` recomputes its hash
// chain and fails, naming the first bad entry, if an entry was changed or
// removed. Read-only, so it needs no break-glass access; run it on a
// schedule and alert on failure.
func auditCmd(ctx context.Context, audit *storage.AuditStore, args []string) error {
	if len(args) != 1 || args[0] != "verify" {
		return errors.New("audit: expected verify")
	}
	n, bad, err := audit.Verify(ctx)
	if err != nil {
		return fmt.Errorf("audit verify: %w", err)
	}
	if bad != 0 {
		return fmt.Errorf("audit verify: the chain breaks at entry %d (of %d checked): it, or the entry before it, was changed, or entries between them were removed", bad, n)
	}
	fmt.Printf("audit log intact: %d entries, hash chain verified\n", n)
	return nil
}
