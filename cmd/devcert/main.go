// Command devcert creates a throwaway CA and certificates for the dev stack.
//
//	go run ./cmd/devcert -out deploy/dev/certs
//
// It writes ca.crt, xmpp.crt/.key (localhost, 127.0.0.1; also used by the
// admin listener), ldap.crt/.key (localhost, ldap) and dex.crt/.key
// (localhost, dex). Never use these outside development.
//
//	go run ./cmd/devcert -peer prosody.test -out deploy/dev/peer
//
// writes a separate CA and a certificate for a federation peer, named
// <domain>.crt/.key as Prosody expects, so the main dev CA (which browsers
// trust) does not have to be replaced.
package main

import (
	"flag"
	"log"
	"os"
	"path/filepath"

	"xmppd/internal/certs"
)

func main() {
	out := flag.String("out", "deploy/dev/certs", "output directory")
	peer := flag.String("peer", "", "issue only a federation peer certificate for this domain, under its own CA")
	flag.Parse()
	if err := os.MkdirAll(*out, 0o755); err != nil {
		log.Fatal(err)
	}
	ca, err := certs.NewDevCA()
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*out, "ca.crt"), ca.CertPEM, 0o644); err != nil {
		log.Fatal(err)
	}
	if *peer != "" {
		if _, err := ca.WriteFiles(*out, *peer, *peer); err != nil {
			log.Fatal(err)
		}
		// The peer's container reads its key as another user.
		if err := os.Chmod(filepath.Join(*out, *peer+".key"), 0o644); err != nil {
			log.Fatal(err)
		}
		log.Printf("wrote federation peer CA and certificate for %s to %s", *peer, *out)
		return
	}
	if _, err := ca.WriteFiles(*out, "xmpp", "localhost", "127.0.0.1"); err != nil {
		log.Fatal(err)
	}
	if _, err := ca.WriteFiles(*out, "ldap", "localhost", "ldap"); err != nil {
		log.Fatal(err)
	}
	if _, err := ca.WriteFiles(*out, "dex", "localhost", "dex"); err != nil {
		log.Fatal(err)
	}
	// The LDAP and Dex containers read their keys as different users.
	for _, k := range []string{"ldap.key", "dex.key"} {
		if err := os.Chmod(filepath.Join(*out, k), 0o644); err != nil {
			log.Fatal(err)
		}
	}
	log.Printf("wrote dev CA and certificates to %s", *out)
}
