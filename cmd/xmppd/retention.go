package main

import (
	"context"
	"log/slog"
	"time"

	"xmppd/internal/config"
	"xmppd/internal/storage"
	"xmppd/internal/upload"
)

// retention deletes data older than the retention settings, hourly and once
// at start. Each setting at zero keeps that data forever.
type retention struct {
	Config  *config.Holder
	Uploads *upload.Service
	Offline *storage.OfflineStore
	Reports *storage.ReportStore
	Log     *slog.Logger
}

func (r *retention) run(ctx context.Context) error {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		r.once(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

func (r *retention) once(ctx context.Context) {
	rc := r.Config.Load().Retention
	now := time.Now()
	jobs := []struct {
		what  string
		keep  time.Duration
		purge func(context.Context, time.Time) (int64, error)
	}{
		{"uploads", rc.Uploads.D(), func(ctx context.Context, c time.Time) (int64, error) {
			n, err := r.Uploads.Purge(ctx, c)
			return int64(n), err
		}},
		{"offline_messages", rc.OfflineMessages.D(), r.Offline.Purge},
		{"spam_reports", rc.SpamReports.D(), r.Reports.PurgeResolved},
	}
	for _, j := range jobs {
		if j.keep <= 0 {
			continue
		}
		jctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		n, err := j.purge(jctx, now.Add(-j.keep))
		cancel()
		switch {
		case err != nil:
			r.Log.Error("retention", "data", j.what, "deleted", n, "err", err)
		case n > 0:
			r.Log.Info("retention", "data", j.what, "deleted", n, "older_than", j.keep.String())
		}
	}
}
