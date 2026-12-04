// Package xmpptest is a minimal XMPP client for integration tests and the
// load generator. It is deliberately strict: it fails on anything unexpected.
package xmpptest

import (
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/coder/websocket"

	"xmppd/internal/xmlstream"
)

const (
	nsTLS  = "urn:ietf:params:xml:ns:xmpp-tls"
	nsSASL = "urn:ietf:params:xml:ns:xmpp-sasl"
	nsBind = "urn:ietf:params:xml:ns:xmpp-bind"
)

// Options configure a connection.
type Options struct {
	Addr  string // host:port for TCP
	WSURL string // wss://... for WebSocket (instead of Addr)
	// RelayTicket, with WSURL pointing at /xmpp-relay, is sent first
	// (urn:xmppd:relay:0); the relay must answer <ready/>.
	RelayTicket string
	// WSServerName is the WebSocket server's TLS name when it differs from
	// Domain, as for a relay serving another server's account.
	WSServerName string
	DirectTLS    bool // XEP-0368 instead of STARTTLS
	Domain       string
	RootCAs      *x509.CertPool
	User         string
	Password     string
	Resource     string
	// TLSMaxVersion, when set, caps the client's TLS version (for negative tests).
	TLSMaxVersion uint16
	Timeout       time.Duration
}

// Client is a connected, authenticated and bound XMPP client.
type Client struct {
	JID string

	o      Options
	conn   net.Conn
	ws     *websocket.Conn
	wsr    io.Reader
	dec    *xmlstream.Decoder
	framed bool

	// Features, when set, makes the client answer disco#info queries with
	// them, as a real client does for entity caps (see Caps).
	Features []string
	// DiscoQueries counts the disco#info queries answered.
	DiscoQueries int

	// Stream management (XEP-0198), once EnableSM or Resume succeeds:
	// Handled counts stanzas received, and <r/> is answered from it unless
	// NoAutoAck is set.
	SM        bool
	Handled   uint32
	NoAutoAck bool
	// Features from the last stream restart.
	StreamFeatures *xmlstream.Element
}

// StreamError is returned when the server ends the stream with an error.
type StreamError struct{ Condition string }

func (e *StreamError) Error() string { return "stream error: " + e.Condition }

// RelayError is a relay's <failure/> answer to a ticket.
type RelayError struct{ Text string }

func (e *RelayError) Error() string { return "relay refused: " + e.Text }

// SASLError is returned when authentication fails.
type SASLError struct{ Condition string }

func (e *SASLError) Error() string { return "sasl failure: " + e.Condition }

// Connect dials, negotiates TLS, authenticates and binds a resource.
func Connect(o Options) (*Client, error) {
	c, err := Open(o)
	if err != nil {
		return nil, err
	}
	if err := c.Login(); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// Open dials and negotiates TLS, stopping before authentication.
func Open(o Options) (*Client, error) {
	if o.Timeout == 0 {
		o.Timeout = 5 * time.Second
	}
	c := &Client{o: o}
	if o.WSURL != "" {
		return c, c.openWS()
	}
	conn, err := net.DialTimeout("tcp", o.Addr, o.Timeout)
	if err != nil {
		return nil, err
	}
	c.conn = conn
	if o.DirectTLS {
		tc := tls.Client(conn, c.tlsConfig("xmpp-client"))
		if err := tc.Handshake(); err != nil {
			conn.Close()
			return nil, err
		}
		c.conn = tc
	}
	c.dec = xmlstream.NewDecoder(c.conn, xmlstream.ModeStream, xmlstream.DefaultLimits)
	features, err := c.restart()
	if err != nil {
		c.Close()
		return nil, err
	}
	if !o.DirectTLS {
		if features.Child(nsTLS, "starttls") == nil {
			return nil, errors.New("server did not offer STARTTLS")
		}
		if err := c.Send(`<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`); err != nil {
			return nil, err
		}
		if e, err := c.Next(); err != nil || e.Local != "proceed" {
			return nil, fmt.Errorf("starttls: %v %v", e, err)
		}
		tc := tls.Client(c.conn, c.tlsConfig())
		if err := tc.Handshake(); err != nil {
			c.Close()
			return nil, err
		}
		c.conn = tc
		if err := c.dec.Reset(tc); err != nil {
			return nil, err
		}
		if c.StreamFeatures, err = c.restart(); err != nil {
			return nil, err
		}
	} else {
		c.StreamFeatures = features
	}
	return c, nil
}

func (c *Client) tlsConfig(alpn ...string) *tls.Config {
	cfg := &tls.Config{ServerName: c.o.Domain, RootCAs: c.o.RootCAs, MinVersion: tls.VersionTLS12, NextProtos: alpn}
	if c.o.TLSMaxVersion != 0 {
		cfg.MaxVersion = c.o.TLSMaxVersion
	}
	return cfg
}

func (c *Client) openWS() error {
	ctx, cancel := context.WithTimeout(context.Background(), c.o.Timeout)
	defer cancel()
	tc := c.tlsConfig()
	if c.o.WSServerName != "" {
		tc.ServerName = c.o.WSServerName
	}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: tc}}
	ws, _, err := websocket.Dial(ctx, c.o.WSURL, &websocket.DialOptions{Subprotocols: []string{"xmpp"}, HTTPClient: hc})
	if err != nil {
		return err
	}
	c.ws, c.framed = ws, true
	c.dec = xmlstream.NewDecoder(c, xmlstream.ModeFramed, xmlstream.DefaultLimits)
	if c.o.RelayTicket != "" {
		if err := c.Send(`<relay xmlns='urn:xmppd:relay:0' ticket='` + c.o.RelayTicket + `'/>`); err != nil {
			return err
		}
		e, err := c.Next()
		if err != nil {
			ws.CloseNow()
			return err
		}
		if e.Local != "ready" {
			ws.CloseNow()
			return &RelayError{Text: e.Text()}
		}
	}
	c.StreamFeatures, err = c.restart()
	return err
}

// Read implements io.Reader over WebSocket frames.
func (c *Client) Read(p []byte) (int, error) {
	for {
		if c.wsr == nil {
			ctx, cancel := context.WithTimeout(context.Background(), c.o.Timeout)
			_, r, err := c.ws.Reader(ctx)
			if err != nil {
				cancel()
				return 0, err
			}
			c.wsr = &cancelReader{r: r, cancel: cancel}
		}
		n, err := c.wsr.Read(p)
		if err == io.EOF {
			c.wsr = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

type cancelReader struct {
	r      io.Reader
	cancel func()
}

func (c *cancelReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if err != nil {
		c.cancel()
	}
	return n, err
}

// restart sends a stream header and returns the features.
func (c *Client) restart() (*xmlstream.Element, error) {
	if c.framed {
		if err := c.Send(`<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' to='` + c.o.Domain + `' version='1.0'/>`); err != nil {
			return nil, err
		}
		if e, err := c.Next(); err != nil || e.Local != "open" {
			return nil, fmt.Errorf("expected <open/>: %v %v", e, err)
		}
	} else {
		if err := c.Send(`<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='` +
			c.o.Domain + `' version='1.0'>`); err != nil {
			return nil, err
		}
		c.setDeadline()
		tok, err := c.dec.Next()
		if err != nil {
			return nil, err
		}
		if tok.Kind != xmlstream.KindStreamOpen {
			return nil, fmt.Errorf("expected stream header, got %s", tok.Raw)
		}
	}
	f, err := c.Next()
	if err != nil {
		return nil, err
	}
	if f.Local != "features" {
		return nil, fmt.Errorf("expected features, got %s", f)
	}
	return f, nil
}

// Login authenticates with SASL PLAIN and binds.
func (c *Client) Login() error {
	if err := c.Authenticate(); err != nil {
		return err
	}
	return c.Bind()
}

// Authenticate runs SASL PLAIN and restarts the stream, leaving the
// features in StreamFeatures.
func (c *Client) Authenticate() error {
	creds := base64.StdEncoding.EncodeToString([]byte("\x00" + c.o.User + "\x00" + c.o.Password))
	if err := c.Send(`<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>` + creds + `</auth>`); err != nil {
		return err
	}
	e, err := c.Next()
	if err != nil {
		return err
	}
	if e.Local == "failure" {
		cond := ""
		if k := e.Elements(); len(k) > 0 {
			cond = k[0].Local
		}
		return &SASLError{Condition: cond}
	}
	if e.Local != "success" {
		return fmt.Errorf("expected success, got %s", e)
	}
	if !c.framed {
		c.dec.Restart()
	}
	f, err := c.restart()
	if err != nil {
		return err
	}
	c.StreamFeatures = f
	if f.Child(nsBind, "bind") == nil {
		return errors.New("bind not offered")
	}
	return nil
}

// Authenticate2 sends a SASL2 <authenticate/> (XEP-0388) with mechanism,
// initial response and extra child elements, and returns what comes back:
// <success/>, <failure/> or <challenge/>. On success, JID is set from the
// authorization identifier and, if no Bind2 was asked for, the stream
// features that follow are read into StreamFeatures.
func (c *Client) Authenticate2(mech string, initial []byte, extra string) (*xmlstream.Element, error) {
	ir := ""
	if initial != nil {
		ir = "<initial-response>" + base64.StdEncoding.EncodeToString(initial) + "</initial-response>"
	}
	if err := c.Send("<authenticate xmlns='urn:xmpp:sasl:2' mechanism='" + mech + "'>" + ir + extra + "</authenticate>"); err != nil {
		return nil, err
	}
	e, err := c.Next()
	if err != nil || e.Local != "success" {
		return e, err
	}
	c.JID = e.Child("urn:xmpp:sasl:2", "authorization-identifier").Text()
	if !strings.Contains(c.JID, "/") && e.Child("urn:xmpp:sm:3", "resumed") == nil {
		f, err := c.Next()
		if err != nil {
			return e, err
		}
		c.StreamFeatures = f
	}
	if r := e.Child("urn:xmpp:sm:3", "resumed"); r != nil {
		c.SM = true
	}
	if b := e.Child("urn:xmpp:bind:0", "bound"); b != nil && b.Child(nsSM, "enabled") != nil {
		c.SM, c.Handled = true, 0
	}
	return e, nil
}

// TLSExporter returns the tls-exporter channel binding (RFC 9266) of a TCP
// connection.
func (c *Client) TLSExporter() []byte {
	tc, ok := c.conn.(*tls.Conn)
	if !ok {
		return nil
	}
	cs := tc.ConnectionState()
	b, _ := cs.ExportKeyingMaterial("EXPORTER-Channel-Binding", nil, 32)
	return b
}

// Bind binds Options.Resource, or a server-chosen one.
func (c *Client) Bind() error {
	res := ""
	if c.o.Resource != "" {
		res = "<resource>" + c.o.Resource + "</resource>"
	}
	if err := c.Send(`<iq type='set' id='bind1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'>` + res + `</bind></iq>`); err != nil {
		return err
	}
	r, err := c.Next()
	if err != nil {
		return err
	}
	j := r.Child(nsBind, "bind")
	if r.Attr("type") != "result" || j == nil {
		return fmt.Errorf("bind failed: %s", r)
	}
	c.JID = j.Child(nsBind, "jid").Text()
	return nil
}

// Send writes raw XML. Over WebSocket, stanzas must carry xmlns='jabber:client'.
func (c *Client) Send(s string) error {
	if c.framed {
		if strings.HasPrefix(s, "<message") || strings.HasPrefix(s, "<presence") || strings.HasPrefix(s, "<iq") {
			i := strings.IndexAny(s, " />")
			s = s[:i] + " xmlns='jabber:client'" + s[i:]
		}
		ctx, cancel := context.WithTimeout(context.Background(), c.o.Timeout)
		defer cancel()
		return c.ws.Write(ctx, websocket.MessageText, []byte(s))
	}
	c.conn.SetWriteDeadline(time.Now().Add(c.o.Timeout))
	_, err := c.conn.Write([]byte(s))
	return err
}

func (c *Client) setDeadline() {
	if c.conn != nil {
		c.conn.SetReadDeadline(time.Now().Add(c.o.Timeout))
	}
}

// Next returns the next top-level element. A stream error becomes *StreamError.
func (c *Client) Next() (*xmlstream.Element, error) {
	for {
		e, err := c.next()
		if err != nil || c.Features == nil || e.Local != "iq" || e.Attr("type") != "get" {
			return e, err
		}
		q := e.Child("http://jabber.org/protocol/disco#info", "query")
		if q == nil {
			return e, err
		}
		c.DiscoQueries++
		var b strings.Builder
		b.WriteString("<iq type='result' id='" + e.Attr("id") + "' to='" + e.Attr("from") + "'><query xmlns='http://jabber.org/protocol/disco#info' node='" + q.Attr("node") + "'>")
		b.WriteString("<identity category='client' type='pc'/>")
		for _, f := range c.Features {
			b.WriteString("<feature var='" + f + "'/>")
		}
		b.WriteString("</query></iq>")
		if err := c.Send(b.String()); err != nil {
			return nil, err
		}
	}
}

// Caps returns a XEP-0115 <c/> element for c.Features.
func (c *Client) Caps() string {
	f := slices.Clone(c.Features)
	sort.Strings(f)
	s := "client/pc//<"
	for _, x := range f {
		s += x + "<"
	}
	h := sha1.Sum([]byte(s))
	return "<c xmlns='http://jabber.org/protocol/caps' hash='sha-1' node='https://xmppd.test' ver='" + base64.StdEncoding.EncodeToString(h[:]) + "'/>"
}

const nsSM = "urn:xmpp:sm:3"

// EnableSM enables stream management and returns the resumption id (empty
// without resume).
func (c *Client) EnableSM(resume bool) (string, error) {
	r := ""
	if resume {
		r = " resume='true'"
	}
	if err := c.Send("<enable xmlns='urn:xmpp:sm:3'" + r + "/>"); err != nil {
		return "", err
	}
	e, err := c.Expect(func(e *xmlstream.Element) bool { return e.Space == nsSM })
	if err != nil {
		return "", err
	}
	if e.Local != "enabled" {
		return "", fmt.Errorf("enable: %s", e)
	}
	c.SM, c.Handled = true, 0
	return e.Attr("id"), nil
}

// Resume sends <resume/> after Authenticate, with Handled as h, and returns
// the server's <resumed/> or <failed/>.
func (c *Client) Resume(previd string, h uint32) (*xmlstream.Element, error) {
	if err := c.Send(fmt.Sprintf("<resume xmlns='urn:xmpp:sm:3' previd='%s' h='%d'/>", previd, h)); err != nil {
		return nil, err
	}
	e, err := c.Next()
	if err != nil {
		return nil, err
	}
	if e.Local == "resumed" {
		c.SM, c.Handled = true, h
	}
	return e, nil
}

// Drop closes the connection without ending the stream, as when a mobile
// network goes away.
func (c *Client) Drop() {
	if c.ws != nil {
		c.ws.CloseNow()
		return
	}
	c.conn.Close()
}

func (c *Client) next() (*xmlstream.Element, error) {
	for {
		e, err := c.next1()
		if err != nil || !c.SM {
			return e, err
		}
		switch {
		case e.Space == nsSM && e.Local == "r" && !c.NoAutoAck:
			if err := c.Send(fmt.Sprintf("<a xmlns='urn:xmpp:sm:3' h='%d'/>", c.Handled)); err != nil {
				return nil, err
			}
			continue
		case e.Space == xmlstream.NSClient && (e.Local == "message" || e.Local == "presence" || e.Local == "iq"):
			c.Handled++
		}
		return e, nil
	}
}

func (c *Client) next1() (*xmlstream.Element, error) {
	c.setDeadline()
	tok, err := c.dec.Next()
	if err != nil {
		return nil, err
	}
	if tok.Kind == xmlstream.KindStreamClose {
		return nil, io.EOF
	}
	ns := xmlstream.NSClient
	outer := []xmlstream.Binding{{Prefix: "stream", URI: xmlstream.NSStream}}
	if c.framed {
		ns, outer = "", nil
	}
	e, err := xmlstream.ParseElement(tok.Raw, ns, outer)
	if err != nil {
		return nil, err
	}
	if e.Local == "error" && e.Space == xmlstream.NSStream {
		cond := ""
		if k := e.Elements(); len(k) > 0 {
			cond = k[0].Local
		}
		return e, &StreamError{Condition: cond}
	}
	return e, nil
}

// Expect reads until an element matches pred, skipping others.
func (c *Client) Expect(pred func(*xmlstream.Element) bool) (*xmlstream.Element, error) {
	for {
		e, err := c.Next()
		if err != nil {
			return e, err
		}
		if pred(e) {
			return e, nil
		}
	}
}

// Online sends initial presence and waits for the server's echo of it
// (RFC 6121 §4.2.2); after that, messages to the bare JID reach this client.
func (c *Client) Online() error {
	if err := c.Send(`<presence/>`); err != nil {
		return err
	}
	_, err := c.Expect(func(e *xmlstream.Element) bool { return e.Local == "presence" && e.Attr("from") == c.JID })
	return err
}

// IQ sends an iq and waits for its response.
func (c *Client) IQ(typ, to, id, payload string) (*xmlstream.Element, error) {
	toAttr := ""
	if to != "" {
		toAttr = " to='" + to + "'"
	}
	if err := c.Send("<iq type='" + typ + "' id='" + id + "'" + toAttr + ">" + payload + "</iq>"); err != nil {
		return nil, err
	}
	return c.Expect(func(e *xmlstream.Element) bool { return e.Local == "iq" && e.Attr("id") == id })
}

// Close ends the stream politely and closes the connection.
func (c *Client) Close() {
	if c.ws != nil {
		c.Send(`<close xmlns='urn:ietf:params:xml:ns:xmpp-framing'/>`)
		c.ws.Close(websocket.StatusNormalClosure, "")
		return
	}
	if c.conn != nil {
		c.Send(`</stream:stream>`)
		c.conn.Close()
	}
}

// Conn exposes the underlying connection for protocol-violation tests.
func (c *Client) Conn() net.Conn { return c.conn }
