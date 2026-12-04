package mam

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// Settings are read on each use, so configuration changes apply at once.
type Settings struct {
	FlushInterval time.Duration // at most 1s
	FlushBatch    int
	Retention     time.Duration // 0 keeps everything
}

// Writer archives messages asynchronously, in batches: stanza IDs are
// assigned before delivery and the database write happens off the routing
// path. Queries flush what is pending first, so they never miss a message
// that was already delivered.
type Writer struct {
	Store    Store
	Settings func() Settings
	Log      *slog.Logger

	once  sync.Once
	ch    chan Entry
	flush chan chan struct{}
}

const queueLen = 1 << 14

func (w *Writer) start() {
	w.once.Do(func() {
		w.ch = make(chan Entry, queueLen)
		w.flush = make(chan chan struct{})
		go w.run()
	})
}

// Archive queues e. If the queue is full (the database is far behind), it
// writes synchronously rather than lose the message.
func (w *Writer) Archive(e Entry) {
	w.start()
	select {
	case w.ch <- e:
	default:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := w.Store.Add(ctx, []Entry{e}); err != nil {
			w.Log.Error("archive write", "err", err)
		}
	}
}

// Flush waits until everything queued so far is written.
func (w *Writer) Flush(ctx context.Context) {
	w.start()
	done := make(chan struct{})
	select {
	case w.flush <- done:
	case <-ctx.Done():
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// Query flushes, then queries the store.
func (w *Writer) Query(ctx context.Context, q Query) ([]Entry, bool, error) {
	w.Flush(ctx)
	return w.Store.Query(ctx, q)
}

// Bounds flushes, then returns the archive's first and last entries.
func (w *Writer) Bounds(ctx context.Context, archive string) (*Entry, *Entry, error) {
	w.Flush(ctx)
	return w.Store.Bounds(ctx, archive)
}

// DeleteArchive removes an archive, after writing what is pending for it.
func (w *Writer) DeleteArchive(ctx context.Context, archive string) error {
	w.Flush(ctx)
	return w.Store.DeleteArchive(ctx, archive)
}

func (w *Writer) run() {
	var batch []Entry
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	purge := time.NewTicker(time.Hour)
	defer purge.Stop()
	write := func() {
		if len(batch) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := w.Store.Add(ctx, batch)
		cancel()
		if err != nil {
			w.Log.Error("archive write", "err", err, "messages", len(batch))
		}
		batch = batch[:0]
	}
	for {
		select {
		case e := <-w.ch:
			if len(batch) == 0 {
				timer.Reset(w.Settings().FlushInterval)
			}
			batch = append(batch, e)
			if len(batch) >= max(1, w.Settings().FlushBatch) {
				timer.Stop()
				write()
			}
		case <-timer.C:
			write()
		case done := <-w.flush:
			// Everything sent before the flush request is in the channel.
			for n := len(w.ch); n > 0; n-- {
				batch = append(batch, <-w.ch)
			}
			timer.Stop()
			write()
			close(done)
		case <-purge.C:
			if r := w.Settings().Retention; r > 0 {
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				n, err := w.Store.Purge(ctx, time.Now().Add(-r))
				cancel()
				if err != nil {
					w.Log.Error("archive retention", "err", err)
				} else if n > 0 {
					w.Log.Info("archive retention", "deleted", n)
				}
			}
		}
	}
}
