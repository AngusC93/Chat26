// Package certs loads server certificates and selects them by SNI.
package certs

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"
)

// Source is a PEM certificate chain and private key on disk.
type Source struct {
	CertFile, KeyFile string
}

// Info describes a loaded certificate, for the admin UI and metrics.
type Info struct {
	Names    []string
	Issuer   string
	NotAfter time.Time
	CertFile string
}

type table struct {
	byName   map[string]*tls.Certificate // exact names and "*.suffix" wildcards
	fallback *tls.Certificate
	info     []Info
}

// Store serves certificates. Reload swaps in a new set atomically, so new
// handshakes use it and existing connections are unaffected.
type Store struct {
	sources []Source
	cur     atomic.Pointer[table]
	now     func() time.Time
}

// NewStore loads sources. It fails if any is unusable.
func NewStore(sources []Source) (*Store, error) {
	s := &Store{sources: sources, now: time.Now}
	if err := s.Reload(); err != nil {
		return nil, err
	}
	return s, nil
}

// Reload re-reads every source. On any error the current set stays in place.
func (s *Store) Reload() error {
	if len(s.sources) == 0 {
		return errors.New("certs: no certificates configured")
	}
	t := &table{byName: map[string]*tls.Certificate{}}
	var errs []error
	for _, src := range s.sources {
		c, info, err := load(src, s.now())
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, n := range info.Names {
			if _, dup := t.byName[n]; !dup {
				t.byName[n] = c
			}
		}
		if t.fallback == nil {
			t.fallback = c
		}
		t.info = append(t.info, info)
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	s.cur.Store(t)
	return nil
}

func load(src Source, now time.Time) (*tls.Certificate, Info, error) {
	c, err := tls.LoadX509KeyPair(src.CertFile, src.KeyFile) // also checks that the key matches
	if err != nil {
		return nil, Info{}, fmt.Errorf("certs: %s: %w", src.CertFile, err)
	}
	leaf := c.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
			return nil, Info{}, fmt.Errorf("certs: %s: %w", src.CertFile, err)
		}
		c.Leaf = leaf
	}
	if now.After(leaf.NotAfter) {
		return nil, Info{}, fmt.Errorf("certs: %s: expired on %s", src.CertFile, leaf.NotAfter.Format(time.DateOnly))
	}
	if now.Before(leaf.NotBefore) {
		return nil, Info{}, fmt.Errorf("certs: %s: not valid until %s", src.CertFile, leaf.NotBefore.Format(time.DateOnly))
	}
	if len(leaf.DNSNames) == 0 {
		return nil, Info{}, fmt.Errorf("certs: %s: no DNS names (subjectAltName) in certificate", src.CertFile)
	}
	names := make([]string, len(leaf.DNSNames))
	for i, n := range leaf.DNSNames {
		names[i] = strings.ToLower(n)
	}
	return &c, Info{Names: names, Issuer: leaf.Issuer.CommonName, NotAfter: leaf.NotAfter, CertFile: src.CertFile}, nil
}

// Covers reports whether some loaded certificate is valid for name.
func (s *Store) Covers(name string) bool {
	_, ok := s.lookup(strings.ToLower(name))
	return ok
}

func (s *Store) lookup(name string) (*tls.Certificate, bool) {
	t := s.cur.Load()
	if c, ok := t.byName[name]; ok {
		return c, true
	}
	if i := strings.IndexByte(name, '.'); i > 0 {
		if c, ok := t.byName["*"+name[i:]]; ok {
			return c, true
		}
	}
	return nil, false
}

// GetCertificate implements tls.Config.GetCertificate.
func (s *Store) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello.ServerName != "" {
		if c, ok := s.lookup(strings.ToLower(hello.ServerName)); ok {
			return c, nil
		}
	}
	return s.cur.Load().fallback, nil
}

// Info lists the loaded certificates.
func (s *Store) Info() []Info { return s.cur.Load().info }

// CurvePreferences are the key exchanges this server offers and accepts, for
// every TLS connection it makes or takes: NIST curves only (ISM-1761, 1763),
// also in hybrids with ML-KEM (ISM-1990, 1996). X25519 and X25519MLKEM768
// are left out: X25519 is not an ASD-approved algorithm, so in the hybrid
// ML-KEM-768 alone would carry the approval. crypto/tls ignores the order
// of this list (it uses its own), so it says what is allowed, not which is
// preferred: [tls] require_p384 in the bootstrap file replaces it with
// P384Only before any connection is made.
var CurvePreferences = []tls.CurveID{
	tls.SecP384r1MLKEM1024,
	tls.CurveP384,
	tls.SecP256r1MLKEM768,
	tls.CurveP256,
	tls.CurveP521,
}

// P384Only are the key exchanges allowed with [tls] require_p384.
var P384Only = []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384}

// ServerConfig returns a TLS 1.3-only server config. alpn is the list of
// supported protocols for Direct TLS (XEP-0368), or nil for STARTTLS.
func (s *Store) ServerConfig(alpn ...string) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: CurvePreferences,
		GetCertificate:   s.GetCertificate,
		NextProtos:       alpn,
	}
}

// ForName returns the certificate for name (exact or wildcard match), or the
// first loaded certificate when none matches. Outgoing server-to-server
// connections present it as their client certificate.
func (s *Store) ForName(name string) *tls.Certificate {
	if c, ok := s.lookup(strings.ToLower(name)); ok {
		return c
	}
	return s.cur.Load().fallback
}
