package certs

import (
	"crypto/tls"
	"os"
	"testing"
	"time"
)

func TestStoreSNIAndReload(t *testing.T) {
	ca, err := NewDevCA()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	a, _ := ca.WriteFiles(dir, "a", "example.com", "*.example.com")
	b, _ := ca.WriteFiles(dir, "b", "other.example")
	s, err := NewStore([]Source{a, b})
	if err != nil {
		t.Fatal(err)
	}
	pick := func(sni string) string {
		c, _ := s.GetCertificate(&tls.ClientHelloInfo{ServerName: sni})
		return c.Leaf.DNSNames[0]
	}
	if pick("example.com") != "example.com" || pick("conference.EXAMPLE.com") != "example.com" ||
		pick("other.example") != "other.example" || pick("") != "example.com" {
		t.Fatal("wrong selection")
	}
	if !s.Covers("upload.example.com") || s.Covers("evil.example") {
		t.Fatal("Covers wrong")
	}

	// A broken replacement must not replace the working set.
	os.WriteFile(b.KeyFile, []byte("garbage"), 0o600)
	if err := s.Reload(); err == nil {
		t.Fatal("reload accepted a bad key")
	}
	if pick("other.example") != "other.example" {
		t.Fatal("failed reload dropped certificate")
	}

	// A valid replacement takes effect.
	b2, _ := ca.WriteFiles(dir, "b", "renamed.example")
	_ = b2
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if !s.Covers("renamed.example") || s.Covers("other.example") {
		t.Fatal("reload not applied")
	}
}

func TestStoreRejectsExpired(t *testing.T) {
	ca, _ := NewDevCA()
	dir := t.TempDir()
	src, _ := ca.WriteFiles(dir, "a", "example.com")
	s := &Store{sources: []Source{src}, now: func() time.Time { return time.Now().Add(365 * 24 * time.Hour) }}
	if err := s.Reload(); err == nil {
		t.Fatal("expired certificate accepted")
	}
}

func TestTLS13Only(t *testing.T) {
	ca, _ := NewDevCA()
	dir := t.TempDir()
	src, _ := ca.WriteFiles(dir, "a", "example.com")
	s, _ := NewStore([]Source{src})
	cfg := s.ServerConfig("xmpp-client")
	if cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 {
		t.Fatal("not TLS 1.3 only")
	}
}
