package c2s_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"hash"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"xmppd/internal/auth"
	"xmppd/internal/xmlstream"
	"xmppd/internal/xmpptest"
)

const (
	nsSASL2 = "urn:xmpp:sasl:2"
	nsBind2 = "urn:xmpp:bind:0"
	nsFAST  = "urn:xmpp:fast:0"
	nsSM    = "urn:xmpp:sm:3"
)

// countingAuth counts trips to the directory.
type countingAuth struct {
	auth.Authenticator
	n atomic.Int32
}

func (c *countingAuth) Authenticate(ctx context.Context, u, p string) (string, error) {
	c.n.Add(1)
	return c.Authenticator.Authenticate(ctx, u, p)
}

func plainIR(user, pw string) []byte { return []byte("\x00" + user + "\x00" + pw) }

func htProof(token, label string, cb []byte) []byte {
	h := hmac.New(sha256.New, []byte(token))
	h.Write([]byte(label))
	h.Write(cb)
	return h.Sum(nil)
}

func open(t *testing.T, e *env, user string) *xmpptest.Client {
	t.Helper()
	c, err := xmpptest.Open(e.opts(user, user+"-pw", ""))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

const agent = "<user-agent id='d4565fa7-4d72-4749-b3d3-740edbf87770'><software>Test</software></user-agent>"

func TestSASL2Features(t *testing.T) {
	e := newEnv(t)
	f := open(t, e, "alice").StreamFeatures
	a := f.Child(nsSASL2, "authentication")
	if a == nil || !strings.Contains(a.String(), ">PLAIN<") {
		t.Fatalf("no SASL2: %s", f)
	}
	in := a.Child(nsSASL2, "inline")
	if in.Child(nsBind2, "bind") == nil || in.Child(nsSM, "sm") == nil {
		t.Fatalf("inline features: %s", in)
	}
	fm := in.Child(nsFAST, "fast")
	if fm == nil || !strings.Contains(fm.String(), "HT-SHA-256-EXPR") || !strings.Contains(fm.String(), "HT-SHA-256-NONE") {
		t.Fatalf("fast: %s", in)
	}
	if strings.Contains(a.String(), "SCRAM") {
		t.Fatal("SCRAM offered without the cache")
	}
	if f.Child("urn:xmpp:sasl-cb:0", "sasl-channel-binding") == nil {
		t.Fatal("channel binding types not advertised")
	}
}

func TestSASL2PlainWithoutBind(t *testing.T) {
	e := newEnv(t)
	c := open(t, e, "alice")
	r, err := c.Authenticate2("PLAIN", plainIR("alice", "wrong"), "")
	if err != nil || r.Local != "failure" || r.Child("urn:ietf:params:xml:ns:xmpp-sasl", "not-authorized") == nil {
		t.Fatalf("bad password: %v %v", r, err)
	}
	r, err = c.Authenticate2("PLAIN", plainIR("alice", "alice-pw"), "")
	if err != nil || r.Local != "success" || c.JID != "alice@example.com" {
		t.Fatalf("plain: %v %v", r, err)
	}
	// No restart: the features follow, and binding works as usual.
	if c.StreamFeatures.Child("urn:ietf:params:xml:ns:xmpp-bind", "bind") == nil {
		t.Fatalf("features after success: %s", c.StreamFeatures)
	}
	if err := c.Bind(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.IQ("get", "example.com", "p", "<ping xmlns='urn:xmpp:ping'/>"); err != nil {
		t.Fatal(err)
	}
}

func TestSASL2Bind2AndFAST(t *testing.T) {
	e := newEnv(t)
	ca := &countingAuth{Authenticator: e.srv.Auth}
	e.srv.Auth = ca

	// First login: password, Bind2 with stream management and carbons, and
	// a FAST token for next time.
	c := open(t, e, "alice")
	r, err := c.Authenticate2("PLAIN", plainIR("alice", "alice-pw"), agent+
		"<bind xmlns='urn:xmpp:bind:0'><tag>Phone</tag><enable xmlns='urn:xmpp:sm:3' resume='true'/><enable xmlns='urn:xmpp:carbons:2'/></bind>"+
		"<request-token xmlns='urn:xmpp:fast:0' mechanism='HT-SHA-256-EXPR'/>")
	if err != nil || r.Local != "success" {
		t.Fatalf("login: %v %v", r, err)
	}
	if !strings.HasPrefix(c.JID, "alice@example.com/Phone.") {
		t.Fatalf("bound as %s", c.JID)
	}
	en := r.Child(nsBind2, "bound").Child(nsSM, "enabled")
	tok := r.Child(nsFAST, "token")
	if en == nil || en.Attr("id") == "" || tok == nil || tok.Attr("token") == "" || tok.Attr("expiry") == "" {
		t.Fatalf("success: %s", r)
	}
	smID, token, jid1 := en.Attr("id"), tok.Attr("token"), c.JID
	online(t, c)
	if ca.n.Load() != 1 {
		t.Fatalf("directory calls: %d", ca.n.Load())
	}

	// The phone loses its connection and comes back with the token, resuming
	// in the same round trip. The directory is not consulted.
	handled := c.Handled
	c.Drop()
	time.Sleep(50 * time.Millisecond)
	bob := e.connect(t, e.opts("bob", "bob-pw", "pc"))
	say(t, bob, jid1, "while you were away")
	base := ca.n.Load() // bob's password login counted too

	n := open(t, e, "alice")
	cb := n.TLSExporter()
	r, err = n.Authenticate2("HT-SHA-256-EXPR", append([]byte("alice\x00"), htProof(token, "Initiator", cb)...),
		agent+"<fast xmlns='urn:xmpp:fast:0' count='1'/>"+fmt.Sprintf("<resume xmlns='urn:xmpp:sm:3' previd='%s' h='%d'/>", smID, handled))
	if err != nil || r.Local != "success" || r.Child(nsSM, "resumed") == nil {
		t.Fatalf("fast resume: %v %v", r, err)
	}
	ad, _ := base64.StdEncoding.DecodeString(r.Child(nsSASL2, "additional-data").Text())
	if !hmac.Equal(ad, htProof(token, "Responder", cb)) {
		t.Fatal("server did not prove it knows the token")
	}
	if n.JID != jid1 {
		t.Fatalf("resumed as %s, want %s", n.JID, jid1)
	}
	expect(t, n, "queued message", bodyIs("while you were away"))
	if ca.n.Load() != base {
		t.Fatalf("FAST login went to the directory: %d calls", ca.n.Load())
	}

	fastLogin := func(count int, extra string) *xmlstream.Element {
		t.Helper()
		c := open(t, e, "alice")
		r, err := c.Authenticate2("HT-SHA-256-EXPR", append([]byte("alice\x00"), htProof(token, "Initiator", c.TLSExporter())...),
			agent+fmt.Sprintf("<fast xmlns='urn:xmpp:fast:0' count='%d'%s/>", count, extra)+"<bind xmlns='urn:xmpp:bind:0'><tag>Phone</tag></bind>")
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	// A reused count is refused; the same client gets the same resource.
	if r := fastLogin(1, ""); r.Local != "failure" {
		t.Fatalf("replayed count: %s", r)
	}
	if r := fastLogin(2, ""); r.Local != "success" || r.Child(nsSASL2, "authorization-identifier").Text() != jid1 {
		t.Fatalf("second fast login: %s", r)
	}
	// The binding is to this TLS connection: a proof for another fails.
	c3 := open(t, e, "alice")
	if r, _ := c3.Authenticate2("HT-SHA-256-EXPR", append([]byte("alice\x00"), htProof(token, "Initiator", cb)...), agent); r.Local != "failure" {
		t.Fatalf("proof from another connection: %s", r)
	}
	// So does a wrong token, or the right one with another mechanism.
	c4 := open(t, e, "alice")
	if r, _ := c4.Authenticate2("HT-SHA-256-NONE", append([]byte("alice\x00"), htProof(token, "Initiator", nil)...), agent); r.Local != "failure" {
		t.Fatalf("token for another mechanism: %s", r)
	}

	// Disabling the account in the directory revokes the token.
	e.srv.Removed("alice")
	if r := fastLogin(3, ""); r.Local != "failure" {
		t.Fatalf("token survived removal: %s", r)
	}
}

func TestFASTInvalidate(t *testing.T) {
	e := newEnv(t)
	c := open(t, e, "alice")
	r, _ := c.Authenticate2("PLAIN", plainIR("alice", "alice-pw"), agent+"<request-token xmlns='urn:xmpp:fast:0' mechanism='HT-SHA-256-NONE'/>")
	token := r.Child(nsFAST, "token").Attr("token")
	login := func(extra string) string {
		c := open(t, e, "alice")
		r, err := c.Authenticate2("HT-SHA-256-NONE", append([]byte("alice\x00"), htProof(token, "Initiator", nil)...), agent+extra)
		if err != nil {
			t.Fatal(err)
		}
		return r.Local
	}
	// The count is required, and an HT-SHA-256-NONE proof (the same every
	// time) cannot be replayed with the same count (ASVS B1).
	if got := login(""); got != "failure" {
		t.Fatalf("no count: %s", got)
	}
	if got := login("<fast xmlns='urn:xmpp:fast:0' count='0'/>"); got != "success" {
		t.Fatalf("first use: %s", got)
	}
	if got := login("<fast xmlns='urn:xmpp:fast:0' count='0'/>"); got != "failure" {
		t.Fatalf("replayed count 0: %s", got)
	}
	if got := login("<fast xmlns='urn:xmpp:fast:0' count='1' invalidate='true'/>"); got != "success" {
		t.Fatal(got)
	}
	if got := login("<fast xmlns='urn:xmpp:fast:0' count='2'/>"); got != "failure" {
		t.Fatalf("invalidated token still works: %s", got)
	}
	// Tokens need a user-agent id.
	r, _ = open(t, e, "alice").Authenticate2("PLAIN", plainIR("alice", "alice-pw"), "<request-token xmlns='urn:xmpp:fast:0' mechanism='HT-SHA-256-NONE'/>")
	if r.Child(nsFAST, "token") != nil {
		t.Fatal("token issued without a user-agent id")
	}
}

// --- SCRAM ---

type scramClient struct {
	h         func() hash.Hash
	user, pw  string
	gs2       string
	cb        []byte
	nonce     string
	firstBare string
	serverSig []byte
}

func (s *scramClient) first() []byte {
	b := make([]byte, 12)
	rand.Read(b)
	s.nonce = base64.RawStdEncoding.EncodeToString(b)
	s.firstBare = "n=" + s.user + ",r=" + s.nonce
	return []byte(s.gs2 + s.firstBare)
}

func (s *scramClient) final(serverFirst []byte) ([]byte, error) {
	a := map[byte]string{}
	for _, p := range strings.Split(string(serverFirst), ",") {
		a[p[0]] = p[2:]
	}
	if !strings.HasPrefix(a['r'], s.nonce) {
		return nil, fmt.Errorf("nonce")
	}
	salt, _ := base64.StdEncoding.DecodeString(a['s'])
	var iters int
	fmt.Sscan(a['i'], &iters)
	salted, _ := pbkdf2.Key(s.h, s.pw, salt, iters, s.h().Size())
	mac := func(k []byte, m string) []byte { h := hmac.New(s.h, k); h.Write([]byte(m)); return h.Sum(nil) }
	ck := mac(salted, "Client Key")
	sum := s.h()
	sum.Write(ck)
	stored := sum.Sum(nil)
	without := "c=" + base64.StdEncoding.EncodeToString(append([]byte(s.gs2), s.cb...)) + ",r=" + a['r']
	auth := s.firstBare + "," + string(serverFirst) + "," + without
	sig := mac(stored, auth)
	proof := make([]byte, len(ck))
	for i := range ck {
		proof[i] = ck[i] ^ sig[i]
	}
	s.serverSig = mac(mac(salted, "Server Key"), auth)
	return []byte(without + ",p=" + base64.StdEncoding.EncodeToString(proof)), nil
}

func (s *scramClient) verify(final []byte) bool {
	return string(final) == "v="+base64.StdEncoding.EncodeToString(s.serverSig)
}

// scramSASL2 runs a SCRAM exchange over SASL2 and reports success, with
// the server's signature checked.
func scramSASL2(t *testing.T, c *xmpptest.Client, mech string, s *scramClient) bool {
	t.Helper()
	r, err := c.Authenticate2(mech, s.first(), "")
	if err != nil {
		t.Fatal(err)
	}
	if r.Local != "challenge" {
		return false
	}
	sf, _ := base64.StdEncoding.DecodeString(r.Text())
	cf, err := s.final(sf)
	if err != nil {
		t.Fatal(err)
	}
	c.Send("<response xmlns='urn:xmpp:sasl:2'>" + base64.StdEncoding.EncodeToString(cf) + "</response>")
	r, err = c.Next()
	if err != nil {
		t.Fatal(err)
	}
	if r.Local != "success" {
		return false
	}
	v, _ := base64.StdEncoding.DecodeString(r.Child(nsSASL2, "additional-data").Text())
	if !s.verify(v) {
		t.Fatal("server signature wrong")
	}
	return true
}

func TestSCRAMCache(t *testing.T) {
	e := newEnv(t)
	rt := *e.srv.Config.Load().Runtime
	rt.LDAP.SCRAMCache = true
	if _, err := e.srv.Config.Apply(2, &rt); err != nil {
		t.Fatal(err)
	}
	f := open(t, e, "alice").StreamFeatures
	if !strings.Contains(f.String(), "SCRAM-SHA-256-PLUS") {
		t.Fatalf("SCRAM not offered: %s", f)
	}
	if strings.Contains(f.String(), "SCRAM-SHA-1") {
		t.Fatalf("SCRAM-SHA-1 offered: %s", f)
	}
	newClient := func(pw string) *scramClient {
		return &scramClient{h: sha256.New, user: "alice", pw: pw, gs2: "n,,"}
	}
	// Nothing cached yet.
	if scramSASL2(t, open(t, e, "alice"), "SCRAM-SHA-256", newClient("alice-pw")) {
		t.Fatal("SCRAM worked before any password login")
	}
	e.connect(t, e.opts("alice", "alice-pw", "learn")) // PLAIN login derives the keys
	deadline := time.Now().Add(5 * time.Second)
	for !scramSASL2(t, open(t, e, "alice"), "SCRAM-SHA-256", newClient("alice-pw")) {
		if time.Now().After(deadline) {
			t.Fatal("SCRAM never worked after a PLAIN login")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if scramSASL2(t, open(t, e, "alice"), "SCRAM-SHA-256", newClient("wrong")) {
		t.Fatal("wrong password accepted")
	}
	// -PLUS binds to the TLS connection.
	c := open(t, e, "alice")
	s := newClient("alice-pw")
	s.gs2, s.cb = "p=tls-exporter,,", c.TLSExporter()
	if !scramSASL2(t, c, "SCRAM-SHA-256-PLUS", s) {
		t.Fatal("SCRAM-SHA-256-PLUS failed")
	}
	// A client that could bind but claims the server cannot is refused.
	s = newClient("alice-pw")
	s.gs2 = "y,,"
	if scramSASL2(t, open(t, e, "alice"), "SCRAM-SHA-256", s) {
		t.Fatal("downgrade accepted")
	}
	// Removal drops the keys.
	e.srv.Removed("alice")
	if scramSASL2(t, open(t, e, "alice"), "SCRAM-SHA-256", newClient("alice-pw")) {
		t.Fatal("SCRAM keys survived removal")
	}
}

// After a secrets key rotation, tokens made with the previous key still
// sign in while it is kept (FASTPrevKey), and stop once it is removed.
func TestFASTKeyRotation(t *testing.T) {
	e := newEnv(t)
	r, _ := open(t, e, "alice").Authenticate2("PLAIN", plainIR("alice", "alice-pw"), agent+"<request-token xmlns='urn:xmpp:fast:0' mechanism='HT-SHA-256-NONE'/>")
	token := r.Child(nsFAST, "token").Attr("token")
	count := 0
	login := func() string {
		count++
		r, err := open(t, e, "alice").Authenticate2("HT-SHA-256-NONE", append([]byte("alice\x00"), htProof(token, "Initiator", nil)...),
			agent+fmt.Sprintf("<fast xmlns='urn:xmpp:fast:0' count='%d'/>", count))
		if err != nil {
			t.Fatal(err)
		}
		return r.Local
	}
	e.srv.FASTPrevKey, e.srv.FASTKey = e.srv.FASTKey, bytes.Repeat([]byte{7}, 32)
	if got := login(); got != "success" {
		t.Fatalf("token from the previous key during rotation: %s", got)
	}
	e.srv.FASTPrevKey = nil
	if got := login(); got != "failure" {
		t.Fatalf("token from the removed key: %s", got)
	}
}
