package certs

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"
)

// The server negotiates the ML-KEM hybrids it allows, prefers them over
// plain ECDHE when a client offers both, and refuses X25519 and
// X25519MLKEM768 (ISM-1990, 1996; security-compliance.md §7).
func TestPostQuantumKeyExchange(t *testing.T) {
	ca, err := NewDevCA()
	if err != nil {
		t.Fatal(err)
	}
	src, _ := ca.WriteFiles(t.TempDir(), "s", "example.com")
	s, err := NewStore([]Source{src})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)

	handshake := func(server []tls.CurveID, client ...tls.CurveID) (tls.CurveID, error) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		cfg := s.ServerConfig()
		if server != nil {
			cfg.CurvePreferences = server
		}
		done := make(chan error, 1)
		go func() {
			cs, err := ln.Accept()
			if err != nil {
				done <- err
				return
			}
			defer cs.Close()
			cs.SetDeadline(time.Now().Add(5 * time.Second))
			done <- tls.Server(cs, cfg).Handshake()
		}()
		cc, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer cc.Close()
		cc.SetDeadline(time.Now().Add(5 * time.Second))
		c := tls.Client(cc, &tls.Config{ServerName: "example.com", RootCAs: roots, MinVersion: tls.VersionTLS13, CurvePreferences: client})
		err = c.Handshake()
		serr := <-done
		if err != nil {
			return 0, err
		}
		if serr != nil {
			return 0, serr
		}
		return c.ConnectionState().CurveID, nil
	}

	for _, want := range []tls.CurveID{tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768} {
		if got, err := handshake(nil, want); err != nil || got != want {
			t.Errorf("client offering %v: got %v, %v", want, got, err)
		}
	}
	if got, err := handshake(nil, tls.SecP384r1MLKEM1024, tls.CurveP384); err != nil || got != tls.SecP384r1MLKEM1024 {
		t.Errorf("client offering the hybrid and P-384: got %v, %v", got, err)
	}
	for _, c := range []tls.CurveID{tls.X25519, tls.X25519MLKEM768} {
		if _, err := handshake(nil, c); err == nil {
			t.Errorf("%v was accepted", c)
		}
	}
	if got, err := handshake(P384Only, tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768); err != nil || got != tls.SecP384r1MLKEM1024 {
		t.Errorf("require_p384: got %v, %v", got, err)
	}
	if _, err := handshake(P384Only, tls.SecP256r1MLKEM768); err == nil {
		t.Error("require_p384 accepted ML-KEM-768")
	}
}
