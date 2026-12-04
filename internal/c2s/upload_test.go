package c2s_test

import (
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"xmppd/internal/xmlstream"
	"xmppd/internal/xmpptest"
)

func setTransfer(t *testing.T, e *env, on bool, version int64) {
	t.Helper()
	rt := *e.srv.Config.Load().Runtime
	rt.FileTransfer.Enabled = on
	rt.FileTransfer.QuotaBytes = 100
	if _, err := e.srv.Config.Apply(version, &rt); err != nil {
		t.Fatal(err)
	}
}

func slot(t *testing.T, c *xmpptest.Client, name string, size int) *xmlstream.Element {
	t.Helper()
	r, err := c.IQ("get", "upload.example.com", "slot-"+name,
		`<request xmlns='urn:xmpp:http:upload:0' filename='`+name+`' size='`+strconv.Itoa(size)+`' content-type='text/plain'/>`)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestHTTPUploadAndTransferSwitch(t *testing.T) {
	e := newEnv(t)
	setTransfer(t, e, true, 2)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.ca.Pool()}}}
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	online(t, alice)
	online(t, bob)

	r, _ := alice.IQ("get", "example.com", "items", `<query xmlns='http://jabber.org/protocol/disco#items'/>`)
	if !strings.Contains(r.String(), "jid='upload.example.com'") {
		t.Fatalf("disco#items: %s", r)
	}
	r, _ = alice.IQ("get", "upload.example.com", "info", `<query xmlns='http://jabber.org/protocol/disco#info'/>`)
	if !strings.Contains(r.String(), "urn:xmpp:http:upload:0") || !strings.Contains(r.String(), "max-file-size") {
		t.Fatalf("disco#info: %s", r)
	}

	body := []byte("hello, file")
	r = slot(t, alice, "notes.txt", len(body))
	s := r.Child("urn:xmpp:http:upload:0", "slot")
	if s == nil {
		t.Fatalf("slot: %s", r)
	}
	put, get := s.Child("urn:xmpp:http:upload:0", "put").Attr("url"), s.Child("urn:xmpp:http:upload:0", "get").Attr("url")

	do := func(method, url, ctype string, b []byte) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(method, url, bytes.NewReader(b))
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		res, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}
	if res := do("PUT", put+"x", "text/plain", body); res.StatusCode != 403 {
		t.Fatalf("tampered slot: %d", res.StatusCode)
	}
	if res := do("PUT", put, "text/html", body); res.StatusCode != 400 {
		t.Fatalf("wrong content type: %d", res.StatusCode)
	}
	if res := do("PUT", put, "text/plain", body); res.StatusCode != 201 {
		t.Fatalf("put: %d", res.StatusCode)
	}
	if res := do("PUT", put, "text/plain", body); res.StatusCode != 409 {
		t.Fatalf("second put: %d", res.StatusCode)
	}
	res, err := hc.Get(get)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(got) != string(body) || res.Header.Get("Content-Type") != "text/plain" ||
		res.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(res.Header.Get("Content-Disposition"), "notes.txt") {
		t.Fatalf("get: %d %q %v", res.StatusCode, got, res.Header)
	}

	// Limits: the quota is 100 bytes and 11 are used.
	if r = slot(t, alice, "big.bin", 95); !hasChild(r, "resource-constraint") {
		t.Fatalf("quota: %s", r)
	}
	if r = slot(t, alice, "huge.bin", 200<<20); !hasChild(r, "file-too-large") {
		t.Fatalf("size: %s", r)
	}
	unused := slot(t, alice, "later.txt", 5).Child("urn:xmpp:http:upload:0", "slot").Child("urn:xmpp:http:upload:0", "put").Attr("url")

	// Peer-to-peer signalling flows while transfer is on.
	jingleFT := `<jingle xmlns='urn:xmpp:jingle:1' action='session-initiate' sid='s1'><content creator='initiator' name='f'><description xmlns='urn:xmpp:jingle:apps:file-transfer:5'/></content></jingle>`
	alice.Send(`<iq type='set' to='bob@example.com/b' id='j0'>` + jingleFT + `</iq>`)
	if _, err := bob.Expect(func(e *xmlstream.Element) bool { return e.Attr("id") == "j0" }); err != nil {
		t.Fatalf("jingle while on: %v", err)
	}

	// Switch off.
	setTransfer(t, e, false, 3)
	r, _ = alice.IQ("get", "example.com", "items2", `<query xmlns='http://jabber.org/protocol/disco#items'/>`)
	if strings.Contains(r.String(), "upload.example.com") {
		t.Fatalf("still listed: %s", r)
	}
	if r = slot(t, alice, "x.txt", 1); !hasChild(r, "not-allowed") || !strings.Contains(r.String(), "disabled by the administrator") {
		t.Fatalf("slot while off: %s", r)
	}
	if res := do("GET", get, "", nil); res.StatusCode != 403 {
		t.Fatalf("get while off: %d", res.StatusCode)
	}
	if res := do("PUT", unused, "text/plain", []byte("12345")); res.StatusCode != 403 {
		t.Fatalf("put while off: %d", res.StatusCode)
	}
	for _, c := range []struct{ id, stanza string }{
		{"j1", `<iq type='set' to='bob@example.com/b' id='j1'>` + jingleFT + `</iq>`},
		{"s5", `<iq type='set' to='bob@example.com/b' id='s5'><query xmlns='http://jabber.org/protocol/bytestreams' sid='x'/></iq>`},
		{"ibb", `<message to='bob@example.com/b' id='ibb'><data xmlns='http://jabber.org/protocol/ibb' sid='x' seq='0'>AAAA</data></message>`},
		{"si", `<iq type='set' to='bob@example.com/b' id='si'><si xmlns='http://jabber.org/protocol/si' id='x'/></iq>`},
	} {
		alice.Send(c.stanza)
		r, err := alice.Expect(func(e *xmlstream.Element) bool { return e.Attr("id") == c.id })
		if err != nil || r.Attr("type") != "error" || !hasChild(r, "not-allowed") {
			t.Fatalf("%s not blocked: %v %v", c.id, r, err)
		}
	}
	// A Jingle call still goes through.
	call := `<jingle xmlns='urn:xmpp:jingle:1' action='session-initiate' sid='c1'><content creator='initiator' name='voice'><description xmlns='urn:xmpp:jingle:apps:rtp:1' media='audio'/></content></jingle>`
	alice.Send(`<iq type='set' to='bob@example.com/b' id='call'>` + call + `</iq>`)
	if m, err := bob.Expect(func(e *xmlstream.Element) bool { return e.Attr("id") == "call" || e.Attr("id") == "j1" }); err != nil || m.Attr("id") != "call" {
		t.Fatalf("call: %v %v", m, err)
	}
	if v := e.srv.TransferFilter.Blocked.Jingle.Value() + e.srv.TransferFilter.Blocked.SOCKS5.Value() +
		e.srv.TransferFilter.Blocked.IBB.Value() + e.srv.TransferFilter.Blocked.SI.Value(); v != 4 {
		t.Fatalf("blocked counters: %d", v)
	}

	// Back on: the old link works again.
	setTransfer(t, e, true, 4)
	if res := do("GET", get, "", nil); res.StatusCode != 200 {
		t.Fatalf("get after re-enabling: %d", res.StatusCode)
	}
}
