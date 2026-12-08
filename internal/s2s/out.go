package s2s

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"xmppd/internal/certs"

	"golang.org/x/net/idna"

	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// target is one place to connect to for a remote domain.
type target struct {
	host      string // DNS name or IP literal
	port      uint16
	directTLS bool // XEP-0368
}

func (t target) String() string {
	s := net.JoinHostPort(t.host, strconv.Itoa(int(t.port)))
	if t.directTLS {
		return "tls://" + s
	}
	return s
}

// errCertificate means the peer's certificate is not valid and policy
// forbids falling back to dialback.
var errCertificate = errors.New("the server's certificate is not valid for its domain")

// targets lists where to connect for domain, in order: a static route, or
// the merged xmpps-server (Direct TLS) and xmpp-server SRV records, or the
// domain itself on port 5269 (RFC 6120 §3.2).
func (s *Server) targets(ctx context.Context, domain string) ([]target, error) {
	if addr, ok := s.Config.Load().Federation.StaticRoutes[domain]; ok {
		hostport, direct := strings.CutPrefix(addr, "tls://")
		host, port, err := net.SplitHostPort(hostport)
		if err != nil {
			return nil, err
		}
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return nil, err
		}
		return []target{{host: host, port: uint16(p), directTLS: direct}}, nil
	}
	ascii, err := idna.Lookup.ToASCII(domain)
	if err != nil {
		return nil, err
	}
	if _, err := netip.ParseAddr(ascii); err == nil {
		return []target{{host: ascii, port: 5269}}, nil
	}
	var direct, plain []SRV
	var derr, perr error
	done := make(chan struct{})
	go func() {
		direct, derr = s.Resolver.LookupSRV(ctx, "xmpps-server", "tcp", ascii)
		close(done)
	}()
	plain, perr = s.Resolver.LookupSRV(ctx, "xmpp-server", "tcp", ascii)
	<-done

	var out []target
	// Merge by priority; at equal priority prefer Direct TLS, which saves a round trip.
	i, j := 0, 0
	for i < len(direct) || j < len(plain) {
		if j >= len(plain) || (i < len(direct) && direct[i].Priority <= plain[j].Priority) {
			out = append(out, target{host: direct[i].Target, port: direct[i].Port, directTLS: true})
			i++
		} else {
			out = append(out, target{host: plain[j].Target, port: plain[j].Port})
			j++
		}
	}
	if len(out) > 0 {
		return out, nil
	}
	if errors.Is(perr, ErrNoService) {
		return nil, fmt.Errorf("%s does not accept server connections", domain)
	}
	for _, e := range []error{perr, derr} {
		if e != nil && !errors.Is(e, errNotFound) && !errors.Is(e, ErrNoService) {
			return nil, e
		}
	}
	return []target{{host: ascii, port: 5269}}, nil
}

// dialTarget connects to t, racing its addresses (RFC 8305 Happy Eyeballs:
// IPv6 first, a new attempt every 250ms or as soon as one fails).
func (s *Server) dialTarget(ctx context.Context, t target) (net.Conn, error) {
	port := strconv.Itoa(int(t.port))
	if _, err := netip.ParseAddr(t.host); err == nil {
		return s.Dial(ctx, "tcp", net.JoinHostPort(t.host, port))
	}
	ips, err := s.Resolver.LookupIP(ctx, t.host)
	if err != nil {
		return nil, err
	}
	ips = interleave(ips)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		c   net.Conn
		err error
	}
	results := make(chan result, len(ips))
	started, finished := 0, 0
	var errs []error
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
		case r := <-results:
			finished++
			if r.err == nil {
				go func(n int) { // close the attempts still in flight that succeed late
					for ; n > 0; n-- {
						if r := <-results; r.c != nil {
							r.c.Close()
						}
					}
				}(started - finished)
				return r.c, nil
			}
			errs = append(errs, r.err)
			if finished == len(ips) {
				return nil, errors.Join(errs...)
			}
			if started < len(ips) {
				break
			}
			continue
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if started < len(ips) {
			addr := net.JoinHostPort(ips[started].String(), port)
			started++
			go func() {
				c, err := s.Dial(ctx, "tcp", addr)
				results <- result{c, err}
			}()
			timer.Reset(250 * time.Millisecond)
		}
	}
}

// interleave orders addresses IPv6, IPv4, IPv6, ... (RFC 8305 §4).
func interleave(ips []netip.Addr) []netip.Addr {
	var v6, v4 []netip.Addr
	for _, ip := range ips {
		if ip.Is4() || ip.Is4In6() {
			v4 = append(v4, ip.Unmap())
		} else {
			v6 = append(v6, ip)
		}
	}
	out := make([]netip.Addr, 0, len(ips))
	for i := 0; i < len(v6) || i < len(v4); i++ {
		if i < len(v6) {
			out = append(out, v6[i])
		}
		if i < len(v4) {
			out = append(out, v4[i])
		}
	}
	return out
}

type purpose uint8

const (
	purposeLink   purpose = iota // carry stanzas from p.local to p.remote
	purposeVerify                // only send a dialback <db:verify/>
)

// connectOut opens an authenticated link for p, trying each target in turn.
func (s *Server) connectOut(ctx context.Context, p pair, why purpose) (*conn, error) {
	ts, err := s.targets(ctx, p.remote)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, t := range ts {
		nc, err := s.dialTarget(ctx, t)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t, err))
			continue
		}
		c, err := s.negotiateOut(ctx, nc, t, p, why)
		if err != nil {
			nc.Close()
			errs = append(errs, fmt.Errorf("%s: %w", t, err))
			if errors.Is(err, errCertificate) || ctx.Err() != nil {
				break
			}
			continue
		}
		return c, nil
	}
	return nil, errors.Join(errs...)
}

// negotiateOut runs TLS and authentication on a fresh connection. For
// purposeLink the returned conn is established, with its reader and writer
// running. For purposeVerify it is ready for a <db:verify/>.
func (s *Server) negotiateOut(ctx context.Context, nc net.Conn, t target, p pair, why purpose) (*conn, error) {
	if tc, ok := nc.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
	}
	c := s.newConn(nc, dirOut)
	c.local, c.remote, c.directTLS = p.local, p.remote, t.directTLS
	c.log = c.log.With("remote", p.remote, "addr", t.String())
	if dl, ok := ctx.Deadline(); ok {
		nc.SetDeadline(dl)
	}
	if t.directTLS {
		if err := c.clientTLS(ctx, true); err != nil {
			return nil, err
		}
	}
	c.dec = xmlstream.NewDecoder(c.nc, xmlstream.ModeStream, s.decoderLimits())
	feats, err := c.openOut()
	if err != nil {
		return nil, err
	}
	if !c.secure {
		if feats.Child(nsTLS, "starttls") == nil {
			return nil, errors.New("the server does not offer TLS")
		}
		if err := c.writeNow([]byte("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")); err != nil {
			return nil, err
		}
		el, err := c.nextElement()
		if err != nil {
			return nil, err
		}
		if el.Space != nsTLS || el.Local != "proceed" {
			return nil, errors.New("STARTTLS refused")
		}
		if err := c.clientTLS(ctx, false); err != nil {
			return nil, err
		}
		if err := c.dec.Reset(c.nc); err != nil {
			return nil, err
		}
		if feats, err = c.openOut(); err != nil {
			return nil, err
		}
	}

	cfg := s.Config.Load()
	peerOK := c.certValidFor(p.remote)
	if why == purposeVerify {
		return c, nil // dialback's trust is in DNS, not the certificate
	}
	if !peerOK && (!cfg.Federation.DialbackFallback || s.requiresValidCert(cfg, p.remote)) {
		s.Metrics.TLSFailures.Certificate.Inc()
		c.log.Warn("server certificate not valid and dialback is not allowed for this domain")
		return nil, errCertificate
	}
	// XEP-0288: only with a verified peer, since its stanzas will be accepted on this stream.
	if peerOK && feats.Child(nsBidiFeature, "bidi") != nil {
		if err := c.writeNow([]byte("<bidi xmlns='urn:xmpp:bidi'/>")); err != nil {
			return nil, err
		}
		c.bidi = true
	}

	method := ""
	if hasMechanism(feats, "EXTERNAL") && s.Certs.Covers(p.local) {
		ok, f, err := c.saslExternal()
		if f != nil {
			feats = f
		}
		if err != nil {
			return nil, err
		}
		if ok {
			method = AuthPKIX
		}
	}
	if method == "" && (feats.Child(nsDialbackFeature, "dialback") != nil || c.headerDeclaresDialback()) {
		if err := c.dialbackOut(); err != nil {
			return nil, err
		}
		method = AuthDialback
		if peerOK {
			method = AuthPKIX // the peer may have accepted our certificate (XEP-0344)
		}
	}
	if method == "" {
		return nil, errors.New("no usable authentication method (SASL EXTERNAL or dialback)")
	}

	// XEP-0198 acks, on links that carry stanzas one way only.
	if !c.bidi && feats.Child(nsSM, "sm") != nil {
		if err := c.writeNow([]byte("<enable xmlns='urn:xmpp:sm:3'/>")); err != nil {
			return nil, err
		}
		el, err := c.nextElement()
		if err != nil {
			return nil, err
		}
		if el.Space == nsSM && el.Local == "enabled" {
			c.sm = &smState{}
		}
	}

	nc.SetDeadline(time.Time{})
	if !s.track(c) {
		return nil, errors.New("shutting down")
	}
	c.startWriter()
	if c.bidi {
		c.addAuthed(p, method) // the peer may send stanzas for p back on this stream
	} else {
		c.mu.Lock()
		c.outMethod = method
		c.mu.Unlock()
		c.established.Store(true)
		s.linkUp(c)
		s.addRoute(p, c)
		c.log.Info("server link authenticated", "local", p.local, "remote", p.remote, "method", method, "bidi", false)
	}
	go c.serveOut()
	return c, nil
}

// clientTLS runs the TLS handshake as the initiating server. The certificate
// is checked afterwards (certValidFor), so policy can allow dialback for
// servers whose certificate does not verify.
func (c *conn) clientTLS(ctx context.Context, direct bool) error {
	sni, _ := idna.Lookup.ToASCII(c.remote)
	local := c.local
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: certs.CurvePreferences,
		ServerName:       sni,
		// Verification happens in certValidFor, per domain and policy.
		InsecureSkipVerify: true, //nolint:gosec
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if crt := c.srv.Certs.ForName(local); crt != nil {
				return crt, nil
			}
			return &tls.Certificate{}, nil
		},
	}
	if direct {
		cfg.NextProtos = []string{"xmpp-server"}
	}
	tc := tls.Client(c.nc, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		c.srv.tlsFailure(err, c.remote, c)
		return err
	}
	c.setTLS(tc)
	return nil
}

// openOut sends our stream header and reads the peer's header and features.
func (c *conn) openOut() (*xmlstream.Element, error) {
	if err := c.writeNow(header(c.local, c.remote, "")); err != nil {
		return nil, err
	}
	tok, err := c.dec.Next()
	if err != nil {
		return nil, err
	}
	if tok.Kind != xmlstream.KindStreamOpen {
		return nil, errors.New("expected a stream header")
	}
	c.outer = append(c.outer[:0], tok.NSDecls...)
	if c.nsDefault() != xmlstream.NSServer {
		return nil, errors.New("the peer did not open a jabber:server stream")
	}
	c.streamID = tok.AttrString("id")
	if v := tok.AttrString("version"); v == "" || strings.HasPrefix(v, "0.") {
		return nil, errors.New("the peer does not support XMPP 1.0")
	}
	el, err := c.nextElement()
	if err != nil {
		return nil, err
	}
	if el.Space != xmlstream.NSStream || el.Local != "features" {
		return nil, fmt.Errorf("expected stream features, got <%s/>", el.Local)
	}
	return el, nil
}

func (c *conn) nsDefault() string {
	for _, b := range c.outer {
		if b.Prefix == "" {
			return b.URI
		}
	}
	return ""
}

func (c *conn) headerDeclaresDialback() bool {
	for _, b := range c.outer {
		if b.URI == nsDialback {
			return true
		}
	}
	return false
}

// nextElement reads the next top-level element during negotiation. A stream
// error or close from the peer becomes an error.
func (c *conn) nextElement() (*xmlstream.Element, error) {
	tok, err := c.dec.Next()
	if err != nil {
		return nil, err
	}
	if tok.Kind == xmlstream.KindStreamClose {
		return nil, errors.New("the peer closed the stream")
	}
	if tok.Kind != xmlstream.KindElement {
		return nil, errors.New("unexpected stream header")
	}
	el, err := xmlstream.ParseElement(tok.Raw, xmlstream.NSServer, c.outer)
	if err != nil {
		return nil, err
	}
	if el.Space == xmlstream.NSStream && el.Local == "error" {
		cond := "undefined-condition"
		if kids := el.Elements(); len(kids) > 0 {
			cond = kids[0].Local
		}
		return nil, fmt.Errorf("stream error from peer: %s", cond)
	}
	return el, nil
}

func hasMechanism(feats *xmlstream.Element, name string) bool {
	m := feats.Child(nsSASL, "mechanisms")
	if m == nil {
		return false
	}
	for _, e := range m.Elements() {
		if e.Local == "mechanism" && strings.TrimSpace(e.Text()) == name {
			return true
		}
	}
	return false
}

// saslExternal authenticates with our certificate. It reports false when the
// peer refuses, so dialback can be tried.
func (c *conn) saslExternal() (bool, *xmlstream.Element, error) {
	authz := base64.StdEncoding.EncodeToString([]byte(c.local))
	if err := c.writeNow([]byte("<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='EXTERNAL'>" + authz + "</auth>")); err != nil {
		return false, nil, err
	}
	el, err := c.nextElement()
	if err != nil {
		return false, nil, err
	}
	switch {
	case el.Space == nsSASL && el.Local == "success":
		c.dec.Restart()
		f, err := c.openOut()
		if err != nil {
			return false, nil, err
		}
		return true, f, nil
	case el.Space == nsSASL && el.Local == "failure":
		c.log.Info("SASL EXTERNAL refused; trying dialback")
		return false, nil, nil
	}
	return false, nil, fmt.Errorf("unexpected <%s/> during SASL", el.Local)
}

// dialbackOut asks the peer to verify us by dialback (XEP-0220 §2.1).
func (c *conn) dialbackOut() error {
	if c.streamID == "" {
		return errors.New("the peer's stream has no id; dialback is impossible")
	}
	key := dialbackKey(c.srv.secret, c.remote, c.local, c.streamID)
	b := []byte("<db:result from='")
	b = xmlstream.EscapeAttr(b, c.local)
	b = append(b, "' to='"...)
	b = xmlstream.EscapeAttr(b, c.remote)
	b = append(b, "'>"+key+"</db:result>"...)
	if err := c.writeNow(b); err != nil {
		return err
	}
	for {
		el, err := c.nextElement()
		if err != nil {
			return err
		}
		if el.Space != nsDialback || el.Local != "result" || el.Attr("from") != c.remote || el.Attr("to") != c.local {
			continue
		}
		switch typ := el.Attr("type"); typ {
		case "valid":
			return nil
		case "error":
			return fmt.Errorf("dialback error from peer: %s", dialbackErrorCondition(el))
		default:
			return fmt.Errorf("dialback refused by peer (%s)", typ)
		}
	}
}

func dialbackErrorCondition(el *xmlstream.Element) string {
	if e := el.Child(nsDialback, "error"); e != nil {
		if kids := e.Elements(); len(kids) > 0 {
			return kids[0].Local
		}
	}
	for _, e := range el.Elements() {
		if e.Local == "error" {
			if kids := e.Elements(); len(kids) > 0 {
				return kids[0].Local
			}
		}
	}
	return stanza.UndefinedCondition
}

// verifyDialback asks the authoritative server for p.remote whether it sent
// key on our stream streamID (XEP-0220 §2.3), on a short-lived connection.
func (s *Server) verifyDialback(ctx context.Context, p pair, streamID, key string) (bool, error) {
	c, err := s.connectOut(ctx, p, purposeVerify)
	if err != nil {
		return false, err
	}
	defer c.closeConn()
	b := []byte("<db:verify from='")
	b = xmlstream.EscapeAttr(b, p.local)
	b = append(b, "' to='"...)
	b = xmlstream.EscapeAttr(b, p.remote)
	b = append(b, "' id='"...)
	b = xmlstream.EscapeAttr(b, streamID)
	b = append(b, "'>"...)
	b = xmlstream.EscapeText(b, key)
	b = append(b, "</db:verify>"...)
	if err := c.writeNow(b); err != nil {
		return false, err
	}
	for {
		el, err := c.nextElement()
		if err != nil {
			return false, err
		}
		if el.Space != nsDialback || el.Local != "verify" || el.Attr("id") != streamID {
			continue
		}
		c.writeNow(closeBytes("", ""))
		switch el.Attr("type") {
		case "valid":
			return true, nil
		case "invalid":
			return false, nil
		default:
			return false, fmt.Errorf("dialback verify error: %s", dialbackErrorCondition(el))
		}
	}
}

// serveOut reads from an established outbound link: stanzas when the link
// is bidirectional, and the stream close.
func (c *conn) serveOut() {
	defer c.srv.untrack(c)
	defer c.cleanup()
	for {
		tok, err := c.dec.Next()
		if err != nil {
			c.readError(err)
			return
		}
		switch tok.Kind {
		case xmlstream.KindStreamClose:
			c.fail(errClose)
			return
		case xmlstream.KindElement:
			switch {
			case tok.NS == xmlstream.NSServer && stanza.IsStanza(tok.Local):
				err = c.onStanza(tok)
			case tok.NS == nsDialback:
				// Late dialback traffic: nothing to do.
			case tok.NS == nsSM && tok.Local == "a":
				err = c.onAck(tok)
			case tok.NS == nsSM && tok.Local == "r":
				err = c.reply(smAck(0)) // nothing arrives on a one-way link
			case tok.NS == xmlstream.NSStream && tok.Local == "error":
				c.log.Info("peer sent a stream error", "error", string(tok.Raw))
				err = errAbort
			default:
				err = serr("unsupported-stanza-type", "")
			}
		default:
			err = serr("not-well-formed", "")
		}
		if err != nil {
			c.fail(err)
			return
		}
	}
}
