// Command xmpp-licence makes the issuing key and signs licence files.
// Keep issuer.key offline: anyone holding it can issue licences.
//
//	xmpp-licence keygen -out issuer.key
//	xmpp-licence issue -key issuer.key -id L-0001 -customer "Example Pty Ltd" \
//	    -expires 2027-12-31 -max-users 250 -domain example.gov.au -out licence.json
//	xmpp-licence verify [-pub issuer.pub] licence.json
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"xmppd/internal/licence"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "issue":
		err = issue(os.Args[2:])
	case "verify":
		err = verify(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "xmpp-licence:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: xmpp-licence keygen -out FILE | issue -key FILE [flags] | verify [-pub FILE] LICENCE")
	os.Exit(2)
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "issuer.key", "private key file to write (must not exist)")
	fs.Parse(args)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(priv.Seed()) + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Wrote %s. Keep it offline and backed up.\nAdd this line to internal/licence/issuer.pub and rebuild:\n", *out)
	fmt.Println(base64.StdEncoding.EncodeToString(pub))
	return nil
}

func readKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New(path + ": not an issuer key")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, strings.ToLower(v)); return nil }

func issue(args []string) error {
	fs := flag.NewFlagSet("issue", flag.ExitOnError)
	keyPath := fs.String("key", "issuer.key", "issuer private key")
	var l licence.Licence
	var domains list
	fs.StringVar(&l.ID, "id", "", "licence id, e.g. L-0001")
	fs.StringVar(&l.Customer, "customer", "", "customer name")
	fs.StringVar(&l.Expires, "expires", "", "last day covered, YYYY-MM-DD")
	fs.IntVar(&l.MaxUsers, "max-users", 0, "accounts covered")
	fs.Var(&domains, "domain", "XMPP domain the licence is for (repeatable)")
	out := fs.String("out", "licence.json", "licence file to write")
	fs.Parse(args)
	l.Issued, l.Domains = time.Now().UTC().Format("2006-01-02"), domains
	key, err := readKey(*keyPath)
	if err != nil {
		return err
	}
	data, err := licence.Sign(l, key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, data, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Wrote %s for %s: %d users until %s.\n", *out, l.Customer, l.MaxUsers, l.Expires)
	return nil
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	pubPath := fs.String("pub", "", "issuer.pub to check against (default: the keys built in)")
	fs.Parse(args)
	if fs.NArg() != 1 {
		usage()
	}
	keys := licence.IssuerKeys()
	if *pubPath != "" {
		b, err := os.ReadFile(*pubPath)
		if err != nil {
			return err
		}
		if keys, err = licence.ParseKeys(b); err != nil {
			return err
		}
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	l, err := licence.Parse(data, keys)
	if err != nil {
		return err
	}
	fmt.Printf("Valid licence %s for %s: %d users until %s", l.ID, l.Customer, l.MaxUsers, l.Expires)
	if len(l.Domains) > 0 {
		fmt.Printf(" (%s)", strings.Join(l.Domains, ", "))
	}
	fmt.Println()
	return nil
}
