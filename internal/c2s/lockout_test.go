package c2s_test

import (
	"context"
	"errors"
	"testing"

	"xmppd/internal/config"
	"xmppd/internal/directory"
	"xmppd/internal/limits"
	"xmppd/internal/xmlstream"
	"xmppd/internal/xmpptest"
)

// After the configured number of failed password sign-ins in a row the
// account is locked: even the right password is refused, a session already
// signed in stays, and a success in between resets the count.
func TestAccountLockout(t *testing.T) {
	e := newEnv(t)
	dir := &directory.Directory{}
	dir.Store(directory.Build("example.com", map[string]*directory.User{
		"alice": {Local: "alice", DN: "uid=alice"}, "bob": {Local: "bob", DN: "uid=bob"}}, nil, 500))
	e.srv.Directory = dir
	e.srv.Bans = &limits.Bans{Store: &limits.MemoryBans{}}
	var audited []string
	e.srv.Audit = func(actor, action, target string, _ map[string]any) { audited = append(audited, action+" "+target) }
	setConfig(t, e, func(r *config.Runtime) { r.Limits.AccountLockoutAttempts = 3 })

	try := func(pw string) error {
		t.Helper()
		c, err := xmpptest.Open(e.opts("alice", pw, "x"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.Authenticate()
	}
	var se *xmpptest.SASLError
	notAuthorized := func(err error) bool { return errors.As(err, &se) && se.Condition == "not-authorized" }

	signedIn := e.connect(t, e.opts("alice", "alice-pw", "desk"))
	online(t, signedIn)

	// Two failures, a success, two more: no lock (the success reset it).
	for _, pw := range []string{"bad1", "bad2", "alice-pw", "bad3", "bad4"} {
		err := try(pw)
		if pw == "alice-pw" != (err == nil) {
			t.Fatalf("%s: %v", pw, err)
		}
	}
	if e.srv.Bans.Account("alice@example.com") != nil {
		t.Fatal("locked although a success came between the failures")
	}
	// Third in a row: locked.
	if err := try("bad5"); !notAuthorized(err) {
		t.Fatalf("bad5: %v", err)
	}
	b := e.srv.Bans.Account("alice@example.com")
	if b == nil || b.By != "lockout" || b.Expires != nil {
		t.Fatalf("ban = %+v", b)
	}
	if err := try("alice-pw"); err == nil || notAuthorized(err) {
		t.Fatalf("right password while locked: %v (want refused as disabled)", err)
	}
	if len(audited) != 1 || audited[0] != "account.locked alice@example.com" {
		t.Fatalf("audit = %v", audited)
	}
	// The session that was already signed in is still there.
	signedIn.Send(`<iq type='get' id='p'><ping xmlns='urn:xmpp:ping'/></iq>`)
	if _, err := signedIn.Expect(func(e *xmlstream.Element) bool { return e.Local == "iq" && e.Attr("id") == "p" }); err != nil {
		t.Fatalf("signed-in session ended: %v", err)
	}
	// Bob is unaffected.
	c, _ := xmpptest.Open(e.opts("bob", "bob-pw", "x"))
	defer c.Close()
	if err := c.Authenticate(); err != nil {
		t.Fatalf("bob: %v", err)
	}
}

// A password changed in the directory ends the account's sessions and
// revokes its FAST tokens, and is audited; other accounts are untouched.
func TestPasswordChangedEndsSessions(t *testing.T) {
	e := newEnv(t)
	var audited []string
	e.srv.Audit = func(actor, action, target string, _ map[string]any) { audited = append(audited, action+" "+target) }
	alice := e.connect(t, e.opts("alice", "alice-pw", "desk"))
	online(t, alice)
	bob := e.connect(t, e.opts("bob", "bob-pw", "desk"))
	online(t, bob)

	e.srv.PasswordChanged("alice")
	if _, err := alice.Expect(func(*xmlstream.Element) bool { return false }); err == nil {
		t.Fatal("alice's session is still open")
	}
	bob.Send(`<iq type='get' id='p'><ping xmlns='urn:xmpp:ping'/></iq>`)
	if _, err := bob.Expect(func(e *xmlstream.Element) bool { return e.Local == "iq" && e.Attr("id") == "p" }); err != nil {
		t.Fatalf("bob's session ended: %v", err)
	}
	if len(audited) != 1 || audited[0] != "account.password_changed alice@example.com" {
		t.Fatalf("audit = %v", audited)
	}
	if e.srv.FAST != nil {
		if toks, _ := e.srv.FAST.List(context.Background(), "alice@example.com"); len(toks) != 0 {
			t.Fatalf("FAST tokens kept: %d", len(toks))
		}
	}
}
