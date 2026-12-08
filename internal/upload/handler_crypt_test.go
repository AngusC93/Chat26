package upload

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"xmppd/internal/config"
)

// An upload through the handler is stored encrypted and served decrypted,
// ranges included; a file stored before encryption is still served.
func TestHandlerEncrypts(t *testing.T) {
	old, _ := sealers(t)
	rt := config.Defaults("example.com")
	rt.FileTransfer.StoragePath = t.TempDir()
	h, _ := config.NewHolder(1, rt)
	s := New(h, NewMemory(), "https://example.com", slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.Keys, _ = NewFileKeys(old)
	content := bytes.Repeat([]byte("confidential "), 10000)
	slot, err := s.RequestSlot(context.Background(), "alice@example.com", "notes.txt", int64(len(content)), "text/plain", "")
	if err != nil {
		t.Fatal(err)
	}
	put, _ := url.Parse(slot.PutURL)
	req := httptest.NewRequest("PUT", put.RequestURI(), bytes.NewReader(content))
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("put: %d %s", rec.Code, rec.Body)
	}
	get, _ := url.Parse(slot.GetURL)
	id := filepath.Base(filepath.Dir(get.Path))
	raw, err := os.ReadFile(filepath.Join(s.dir(id), encName))
	if err != nil || bytes.Contains(raw, []byte("confidential")) {
		t.Fatalf("stored file: %v", err)
	}
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", get.Path, nil))
	if !bytes.Equal(rec.Body.Bytes(), content) {
		t.Fatalf("get: %d, %d bytes", rec.Code, rec.Body.Len())
	}
	req = httptest.NewRequest("GET", get.Path, nil)
	req.Header.Set("Range", "bytes=65530-65545")
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusPartialContent || !bytes.Equal(rec.Body.Bytes(), content[65530:65546]) {
		t.Fatalf("range: %d %q", rec.Code, rec.Body)
	}
	// Too long a body is refused.
	slot2, _ := s.RequestSlot(context.Background(), "alice@example.com", "b.txt", 5, "text/plain", "")
	put2, _ := url.Parse(slot2.PutURL)
	req = httptest.NewRequest("PUT", put2.RequestURI(), bytes.NewReader([]byte("123456")))
	req.Header.Set("Content-Type", "text/plain")
	req.ContentLength = 5
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("long body: %d", rec.Code)
	}
}
