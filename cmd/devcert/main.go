// Command devcert creates a throwaway CA and certificates for the dev stack.
//
//	go run ./cmd/devcert -out deploy/dev/certs
//
// It writes ca.crt, xmpp.crt/.key (localhost, 127.0.0.1) and
// ldap.crt/.key (localhost, ldap). Never use these outside development.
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
	if _, err := ca.WriteFiles(*out, "xmpp", "localhost", "127.0.0.1"); err != nil {
		log.Fatal(err)
	}
	if _, err := ca.WriteFiles(*out, "ldap", "localhost", "ldap"); err != nil {
		log.Fatal(err)
	}
	// The LDAP container reads its key as a different user.
	if err := os.Chmod(filepath.Join(*out, "ldap.key"), 0o644); err != nil {
		log.Fatal(err)
	}
	log.Printf("wrote dev CA and certificates to %s", *out)
}
