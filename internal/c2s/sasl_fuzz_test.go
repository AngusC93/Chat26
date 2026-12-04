package c2s

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"xmppd/internal/auth"
	"xmppd/internal/config"
	"xmppd/internal/roster"
)

// FuzzSASL drives every mechanism this server offers without TLS (PLAIN,
// SCRAM-SHA-1/256/512 and HT-SHA-256-NONE) with two arbitrary client
// messages. Whatever arrives, an exchange must not panic, must fail only
// with a SASL condition, and may only ever succeed for alice; PLAIN only
// with her password.
func FuzzSASL(f *testing.F) {
	rt := config.Defaults("example.com")
	rt.Limits.LoginRatePerIP = 1e9
	rt.LDAP.SCRAMCache = true
	holder, err := config.NewHolder(1, rt)
	if err != nil {
		f.Fatal(err)
	}
	srv := New(holder, nil, auth.NewStatic("alice", "alice-pw"), roster.NewMemory(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	// SCRAM keys for alice, as a PLAIN login would have left them.
	for _, h := range scramHashes {
		salt := make([]byte, 16)
		rand.Read(salt)
		stored, server := scramKeys(h, "alice-pw", salt, scramIters)
		b, _ := json.Marshal(scramCreds{Salt: salt, Iters: scramIters, Stored: stored, Server: server, Created: time.Now()})
		if err := srv.UserData.Put(context.Background(), "alice@example.com", scramKind, h.name, b); err != nil {
			f.Fatal(err)
		}
	}
	mechs := []string{"PLAIN", "SCRAM-SHA-1", "SCRAM-SHA-256", "SCRAM-SHA-512", mechHTNone}

	f.Add(uint8(0), []byte("\x00alice\x00alice-pw"), []byte(nil))
	f.Add(uint8(0), []byte("alice@example.com\x00alice\x00wrong"), []byte(nil))
	f.Add(uint8(0), []byte(nil), []byte("\x00alice\x00alice-pw"))
	f.Add(uint8(2), []byte("n,,n=alice,r=abcdefgh"), []byte("c=biws,r=abcdefgh,p=AAAA"))
	f.Add(uint8(1), []byte("y,a=alice@example.com,n=al=2Cice,r=x"), []byte("c=eSxhPWFsaWNl,r=x,p="))
	f.Add(uint8(3), []byte("p=tls-exporter,,n=alice,r=x"), []byte(""))
	f.Add(uint8(2), []byte("n,,m=ext,n=alice,r=x"), []byte(nil))
	f.Add(uint8(4), []byte("alice\x00"+string(make([]byte, 32))), []byte(nil))
	f.Add(uint8(4), []byte("alice@other.example\x00proof"), []byte(nil))

	f.Fuzz(func(t *testing.T, which uint8, first, second []byte) {
		name := mechs[int(which)%len(mechs)]
		ss := srv.newSession(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1})
		ss.domain = "example.com"
		m, err := ss.startMech(name, true)
		if err != nil {
			t.Fatalf("%s: start: %v", name, err)
		}
		done, last := false, []byte(nil)
		for _, in := range [][]byte{first, second} {
			last = in
			_, done, err = m.next(in)
			if err != nil {
				var se *saslError
				if !errors.As(err, &se) {
					t.Fatalf("%s: %v is not a SASL failure", name, err)
				}
				return
			}
			if done {
				break
			}
		}
		if !done {
			return
		}
		if m.local() != "alice" {
			t.Fatalf("%s: authenticated as %q", name, m.local())
		}
		if name != "PLAIN" {
			t.Fatalf("%s succeeded from fuzzed input: %q %q", name, first, second)
		}
		if !bytes.HasSuffix(last, []byte("\x00alice-pw")) {
			t.Fatalf("PLAIN succeeded without the password: %q", last)
		}
	})
}
