package upload

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"xmppd/internal/config"
)

// A marked file is served only with a valid, unexpired ticket; the label is
// signed into the slot so it cannot be changed on upload.
func TestDownloadTickets(t *testing.T) {
	rt := config.Defaults("example.com")
	rt.FileTransfer.StoragePath = t.TempDir()
	h, _ := config.NewHolder(1, rt)
	s := New(h, NewMemory(), "https://example.com", slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.Protected = func(label string) bool { return label != "" }
	ctx := context.Background()
	put := func(label string) *Slot {
		slot, err := s.RequestSlot(ctx, "alice@example.com", "a.png", 3, "image/png", label)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(slot.PutURL)
		req := httptest.NewRequest("PUT", u.RequestURI(), bytes.NewReader([]byte("abc")))
		req.Header.Set("Content-Type", "image/png")
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("put: %d %s", rec.Code, rec.Body)
		}
		return slot
	}
	get := func(u string) int {
		p, _ := url.Parse(u)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", p.RequestURI(), nil))
		return rec.Code
	}

	plain := put("")
	if c := get(plain.GetURL); c != http.StatusOK {
		t.Fatalf("unmarked file: %d", c)
	}
	marked := put("protected")
	if c := get(marked.GetURL); c != http.StatusForbidden {
		t.Fatalf("marked file without a ticket: %d", c)
	}
	f, ok, _ := s.Lookup(ctx, marked.GetURL)
	if !ok || f.Label != "protected" {
		t.Fatalf("lookup: %+v %v", f, ok)
	}
	tk := s.Ticket(marked.GetURL, f.ID, "bob@example.com")
	if c := get(tk); c != http.StatusOK {
		t.Fatalf("with a ticket: %d", c)
	}
	// A ticket for another user, a forged one, or an expired one fails.
	if c := get(strings.Replace(tk, "bob%40", "eve%40", 1)); c != http.StatusForbidden {
		t.Fatalf("ticket for another user: %d", c)
	}
	exp := time.Now().Add(-time.Minute).Unix()
	old := marked.GetURL + "?" + url.Values{"t": {strconv.FormatInt(exp, 10) + "." + s.ticketSig(f.ID, "bob@example.com", exp)},
		"u": {"bob@example.com"}}.Encode()
	if c := get(old); c != http.StatusForbidden {
		t.Fatalf("expired ticket: %d", c)
	}
	// Dropping the label from the slot breaks its signature.
	slot, _ := s.RequestSlot(ctx, "alice@example.com", "b.png", 3, "image/png", "protected")
	u, _ := url.Parse(strings.Replace(slot.PutURL, "&l=protected", "", 1))
	req := httptest.NewRequest("PUT", u.RequestURI(), bytes.NewReader([]byte("abc")))
	req.Header.Set("Content-Type", "image/png")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("label removed from slot: %d", rec.Code)
	}
	if ids := s.FileIDs([]byte("see " + marked.GetURL + " and https://other.org/upload/" + f.ID + "/x")); len(ids) != 1 || ids[0] != f.ID {
		t.Fatalf("file ids: %v", ids)
	}
}
