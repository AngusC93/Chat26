package c2s_test

import (
	"bytes"
	"crypto/tls"
	"net/http"
	"strings"
	"testing"

	"xmppd/internal/config"
	"xmppd/internal/xmlstream"
)

// Marked attachments: the slot carries the marking, the uploader must be
// cleared for it, downloads need a ticket only cleared users get, and a
// link can't go out in a message marked lower than the file.
func TestMarkedAttachments(t *testing.T) {
	e, _ := labelsEnv(t, false) // bob cleared for PROTECTED, alice not
	setConfig(t, e, func(r *config.Runtime) { r.FileTransfer.Enabled = true })
	e.srv.Upload.Protected = e.srv.DownloadProtected
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.ca.Pool()}}}
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	online(t, alice)
	online(t, bob)

	r, _ := bob.IQ("get", "upload.example.com", "info", `<query xmlns='http://jabber.org/protocol/disco#info'/>`)
	if !strings.Contains(r.String(), "urn:xmppd:upload:auth:0") {
		t.Fatalf("disco: %s", r)
	}
	req := func(label string) string {
		return `<request xmlns='urn:xmpp:http:upload:0' filename='brief.txt' size='5' content-type='text/plain'>` + label + `</request>`
	}
	// alice may not upload a PROTECTED file.
	r, _ = alice.IQ("get", "upload.example.com", "s1", req(labelXML("protected")))
	if r.Attr("type") != "error" || !strings.Contains(r.String(), "not cleared") {
		t.Fatalf("uncleared upload: %s", r)
	}
	r, err := bob.IQ("get", "upload.example.com", "s2", req(labelXML("protected")))
	if err != nil || r.Attr("type") != "result" {
		t.Fatalf("slot: %v %v", r, err)
	}
	s := r.Child("urn:xmpp:http:upload:0", "slot")
	put, get := s.Child("urn:xmpp:http:upload:0", "put").Attr("url"), s.Child("urn:xmpp:http:upload:0", "get").Attr("url")
	pr, _ := http.NewRequest("PUT", put, bytes.NewReader([]byte("hello")))
	pr.Header.Set("Content-Type", "text/plain")
	if res, err := hc.Do(pr); err != nil || res.StatusCode != 201 {
		t.Fatalf("put: %v %v", res, err)
	}
	status := func(u string) int {
		res, err := hc.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if c := status(get); c != 403 {
		t.Fatalf("download without a ticket: %d", c)
	}
	ticket := func(c interface {
		IQ(string, string, string, string) (*xmlstream.Element, error)
	}, id string) *xmlstream.Element {
		r, err := c.IQ("get", "upload.example.com", id, `<download xmlns='urn:xmppd:upload:auth:0' url='`+get+`'/>`)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := ticket(alice, "t1"); r.Attr("type") != "error" || !strings.Contains(r.String(), "Not cleared for PROTECTED") {
		t.Fatalf("uncleared ticket: %s", r)
	}
	r = ticket(bob, "t2")
	d := r.Child("urn:xmppd:upload:auth:0", "download")
	if d == nil || status(d.Attr("url")) != 200 {
		t.Fatalf("ticket: %s", r)
	}

	// The link may not go out under a lower marking.
	bob.Send("<message type='chat' id='m1' to='carol@example.com'><body>" + get + "</body>" + labelXML("official") + "</message>")
	expect(t, bob, "low-marked link", refusedWith("m1", "The attachment is marked PROTECTED"))
}
