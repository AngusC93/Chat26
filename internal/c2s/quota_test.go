package c2s_test

import (
	"fmt"
	"testing"

	"xmppd/internal/config"
)

// The caps in presence.go.
const (
	maxPrivateKeys = 256
	maxRosterItems = 5000
)

// Per-user storage caps (ASVS D1).
func TestStorageCaps(t *testing.T) {
	e := newEnv(t)
	rt := config.Defaults("example.com")
	rt.Limits.LoginRatePerIP, rt.Limits.C2SStanzaRate, rt.Limits.C2SStanzaBurst = 1000, 1e6, 1e6
	if _, err := e.srv.Config.Apply(2, rt); err != nil {
		t.Fatal(err)
	}
	c := e.connect(t, e.opts("alice", "alice-pw", "r"))
	private := func(i int) string {
		r, err := c.IQ("set", "", fmt.Sprintf("p%d", i), fmt.Sprintf(`<query xmlns='jabber:iq:private'><x xmlns='urn:test:%d'/></query>`, i))
		if err != nil {
			t.Fatal(err)
		}
		return r.Attr("type")
	}
	for i := range maxPrivateKeys {
		if got := private(i); got != "result" {
			t.Fatalf("private key %d: %s", i, got)
		}
	}
	if got := private(maxPrivateKeys); got != "error" {
		t.Fatalf("private key over the cap: %s", got)
	}
	if got := private(0); got != "result" {
		t.Fatalf("rewriting an existing key: %s", got)
	}

	roster := func(i int) string {
		r, err := c.IQ("set", "", fmt.Sprintf("r%d", i), fmt.Sprintf(`<query xmlns='jabber:iq:roster'><item jid='u%d@example.net'/></query>`, i))
		if err != nil {
			t.Fatal(err)
		}
		return r.Attr("type")
	}
	for i := range maxRosterItems {
		if got := roster(i); got != "result" {
			t.Fatalf("roster item %d: %s", i, got)
		}
	}
	if got := roster(maxRosterItems); got != "error" {
		t.Fatalf("roster item over the cap: %s", got)
	}
}
