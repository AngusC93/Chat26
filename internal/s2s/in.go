package s2s

import (
	"context"
	"crypto/hmac"
	"crypto/tls"
	"encoding/base64"
	"net"
	"strings"
	"time"

	"xmppd/internal/jid"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// handleIn serves one connection from another server.
func (s *Server) handleIn(nc net.Conn, directTLS bool) {
	c := s.newConn(nc, dirIn)
	c.directTLS = directTLS // before track: the admin view reads it
	if !s.track(c) {
		nc.Close()
		return
	}
	defer s.untrack(c)
	if tc, ok := nc.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
	}
	if directTLS {
		tc := tls.Server(nc, s.inboundTLS("xmpp-server"))
		if err := handshake(tc, s.NegotiationTimeout); err != nil {
			s.tlsFailure(err, "", c)
			nc.Close()
			return
		}
		c.setTLS(tc)
		c.startWriter()
	}
	c.dec = xmlstream.NewDecoder(c.nc, xmlstream.ModeStream, s.decoderLimits())
	c.serveIn()
}

func handshake(tc *tls.Conn, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return tc.HandshakeContext(ctx)
}

// inboundTLS asks for the peer's certificate without letting the TLS layer
// judge it: the stream decides whether to trust it, per domain.
func (s *Server) inboundTLS(alpn ...string) *tls.Config {
	cfg := s.Certs.ServerConfig(alpn...)
	cfg.ClientAuth = tls.RequestClientCert
	return cfg
}

func (c *conn) serveIn() {
	defer c.cleanup()
	timer := time.AfterFunc(c.srv.NegotiationTimeout, func() {
		if !c.established.Load() {
			c.terminate("connection-timeout", "")
		}
	})
	defer timer.Stop()
	for {
		tok, err := c.dec.Next()
		if err != nil {
			c.readError(err)
			return
		}
		switch tok.Kind {
		case xmlstream.KindStreamOpen:
			err = c.inOpen(tok)
		case xmlstream.KindStreamClose:
			err = errClose
		case xmlstream.KindElement:
			if !c.headerSent {
				err = serr("not-well-formed", "expected stream header")
			} else {
				err = c.inElement(tok)
			}
		}
		if err != nil {
			c.fail(err)
			return
		}
	}
}

func (c *conn) inOpen(tok *xmlstream.Token) error {
	c.outer = append(c.outer[:0], tok.NSDecls...)
	defaultNS := ""
	for _, b := range tok.NSDecls {
		if b.Prefix == "" {
			defaultNS = b.URI
		}
	}
	if l := tok.AttrString("xml:lang"); l != "" {
		c.lang = l
	}
	srv := c.srv
	to, err := jid.Parse(tok.AttrString("to"))
	if err != nil || !to.IsDomain() || !srv.Router.IsLocal(to.Domain()) {
		return serr("host-unknown", "")
	}
	if c.local != "" && c.local != to.Domain() {
		return serr("host-unknown", "domain changed during negotiation")
	}
	remote := c.remote
	if f := tok.AttrString("from"); f != "" {
		from, err := jid.Parse(f)
		if err != nil || !from.IsDomain() {
			c.setNames(to.Domain(), remote)
			return serr("invalid-from", "")
		}
		if remote != "" && remote != from.Domain() {
			c.setNames(to.Domain(), remote)
			return serr("invalid-from", "domain changed during negotiation")
		}
		remote = from.Domain()
	}
	c.setNames(to.Domain(), remote)
	c.streamID = newID()
	c.sendHeader()
	if defaultNS != xmlstream.NSServer {
		return serr("invalid-namespace", "content namespace must be jabber:server")
	}
	if v := tok.AttrString("version"); v == "" || strings.HasPrefix(v, "0.") {
		return serr("unsupported-version", "XMPP 1.0 or later is required")
	}
	if c.remote != "" {
		if cond := srv.policy(srv.Config.Load(), c.remote); cond != "" {
			return serr("policy-violation", "federation with "+c.remote+" is not allowed")
		}
	}
	return c.write(c.inFeatures())
}

func (c *conn) inFeatures() []byte {
	b := []byte("<stream:features>")
	switch {
	case !c.secure:
		b = append(b, "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls>"...)
	case !c.saslDone:
		if c.remote != "" && c.certValidFor(c.remote) {
			b = append(b, "<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>EXTERNAL</mechanism></mechanisms>"...)
		}
		b = append(b, "<dialback xmlns='urn:xmpp:features:dialback'><errors/></dialback>"...)
		if !c.bidi {
			b = append(b, "<bidi xmlns='urn:xmpp:features:bidi'/>"...)
		}
	}
	if c.secure && !c.bidi {
		b = append(b, smFeat...)
	}
	return append(b, "</stream:features>"...)
}

func (c *conn) inElement(tok *xmlstream.Token) error {
	switch {
	case tok.NS == nsTLS && tok.Local == "starttls":
		if c.secure {
			return serr("policy-violation", "TLS is already in use")
		}
		return c.inStartTLS()
	case !c.secure:
		return serr("policy-violation", "TLS is required")
	case tok.NS == xmlstream.NSServer && stanza.IsStanza(tok.Local):
		err := c.onStanza(tok)
		if err == nil && c.smIn {
			c.handled++
		}
		return err
	case tok.NS == nsSM:
		return c.inSM(tok)
	case tok.NS == nsSASL:
		return c.inSASL(tok)
	case tok.NS == nsBidi && tok.Local == "bidi":
		if !c.established.Load() {
			c.mu.Lock()
			c.bidi = true
			c.mu.Unlock()
		}
		return nil
	case tok.NS == nsDialback && tok.Local == "result":
		return c.inDialbackResult(tok)
	case tok.NS == nsDialback && tok.Local == "verify":
		return c.inDialbackVerify(tok)
	case tok.NS == xmlstream.NSStream && tok.Local == "error":
		c.log.Info("peer sent a stream error", "error", string(tok.Raw))
		return errAbort
	}
	return serr("unsupported-stanza-type", "")
}

func (c *conn) inStartTLS() error {
	if err := c.writeNow([]byte("<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")); err != nil {
		return err
	}
	if c.dec.Buffered() > 0 { // plaintext pipelined after <starttls/>: never accept it
		c.log.Warn("data pipelined after <starttls/>; dropping connection")
		return errAbort
	}
	tc := tls.Server(c.nc, c.srv.inboundTLS())
	if err := handshake(tc, c.srv.NegotiationTimeout); err != nil {
		c.srv.tlsFailure(err, c.remote, c)
		return errAbort
	}
	c.setTLS(tc)
	c.headerSent = false
	c.startWriter()
	return c.dec.Reset(tc)
}

// inSASL handles SASL EXTERNAL: the peer authenticates with its certificate.
func (c *conn) inSASL(tok *xmlstream.Token) error {
	if c.saslDone {
		return serr("policy-violation", "already authenticated")
	}
	el, err := xmlstream.ParseElement(tok.Raw, xmlstream.NSServer, c.outer)
	if err != nil {
		return serr("not-well-formed", "")
	}
	failure := func(cond string) error {
		return c.write([]byte("<failure xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><" + cond + "/></failure>"))
	}
	switch tok.Local {
	case "abort":
		return failure("aborted")
	case "auth":
	default:
		return serr("unsupported-stanza-type", "")
	}
	if el.Attr("mechanism") != "EXTERNAL" {
		return failure("invalid-mechanism")
	}
	identity := c.remote
	if data := strings.TrimSpace(el.Text()); data != "" && data != "=" {
		b, err := base64.StdEncoding.DecodeString(data)
		if err != nil {
			return failure("incorrect-encoding")
		}
		z, err := jid.Parse(string(b))
		if err != nil || !z.IsDomain() || (identity != "" && z.Domain() != identity) {
			return failure("invalid-authzid")
		}
		identity = z.Domain()
	}
	if identity == "" || !c.certValidFor(identity) || c.srv.policy(c.srv.Config.Load(), identity) != "" {
		return failure("not-authorized")
	}
	c.setNames(c.local, identity)
	c.saslDone = true
	c.addAuthed(pair{c.local, identity}, AuthPKIX)
	if err := c.write([]byte("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>")); err != nil {
		return err
	}
	c.headerSent = false
	c.dec.Restart()
	return nil
}

// inDialbackResult handles XEP-0220 <db:result/> from an originating server
// that wants to send stanzas from 'from' to our domain 'to'.
func (c *conn) inDialbackResult(tok *xmlstream.Token) error {
	el, err := xmlstream.ParseElement(tok.Raw, xmlstream.NSServer, c.outer)
	if err != nil {
		return serr("not-well-formed", "")
	}
	if el.Attr("type") != "" {
		return nil // results flow the other way on this stream
	}
	srv := c.srv
	from, err1 := jid.Parse(el.Attr("from"))
	to, err2 := jid.Parse(el.Attr("to"))
	if err1 != nil || err2 != nil || !from.IsDomain() || !to.IsDomain() {
		return serr("improper-addressing", "")
	}
	if !srv.Router.IsLocal(to.Domain()) {
		return c.write(dialbackError("result", to.Domain(), from.Domain(), "", "cancel", stanza.ItemNotFound))
	}
	p := pair{to.Domain(), from.Domain()}
	cfg := srv.Config.Load()
	if cond := srv.policy(cfg, p.remote); cond != "" {
		return c.write(dialbackError("result", p.local, p.remote, "", "cancel", stanza.PolicyViolation))
	}
	if c.remote == "" {
		c.setNames(c.local, p.remote)
	}
	key := strings.TrimSpace(el.Text())
	// XEP-0344: a certificate valid for the claimed domain authenticates it
	// without asking its authoritative server.
	if c.certValidFor(p.remote) {
		c.addAuthed(p, AuthPKIX)
		return c.write(dialbackResult(p.local, p.remote, "valid"))
	}
	if !cfg.Federation.DialbackFallback || srv.requiresValidCert(cfg, p.remote) || key == "" {
		srv.Metrics.DialbackFailures.Inc()
		c.log.Info("refusing dialback: a valid certificate is required", "remote", p.remote)
		c.write(dialbackResult(p.local, p.remote, "invalid"))
		return serr("not-authorized", "a valid certificate is required for "+p.remote)
	}
	c.mu.Lock()
	if c.verifying >= maxPendingVerifications {
		c.mu.Unlock()
		return serr("policy-violation", "too many pending dialback requests")
	}
	c.verifying++
	c.mu.Unlock()

	streamID := c.streamID
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), srv.ConnectTimeout)
		defer cancel()
		ok, err := srv.verifyDialback(ctx, p, streamID, key)
		c.mu.Lock()
		c.verifying--
		c.mu.Unlock()
		switch {
		case err != nil:
			srv.Metrics.DialbackFailures.Inc()
			c.log.Info("dialback verification failed", "remote", p.remote, "err", err)
			c.write(dialbackError("result", p.local, p.remote, "", "cancel", stanza.RemoteServerNotFound))
		case !ok:
			srv.Metrics.DialbackFailures.Inc()
			c.log.Warn("dialback key rejected by the authoritative server", "remote", p.remote)
			c.write(dialbackResult(p.local, p.remote, "invalid"))
			c.terminate("not-authorized", "")
		default:
			srv.Metrics.DialbackVerified.Inc()
			c.addAuthed(p, AuthDialback)
			c.write(dialbackResult(p.local, p.remote, "valid"))
		}
	}()
	return nil
}

// inDialbackVerify answers <db:verify/> as the authoritative server: did we
// send this key on a stream with this id?
func (c *conn) inDialbackVerify(tok *xmlstream.Token) error {
	el, err := xmlstream.ParseElement(tok.Raw, xmlstream.NSServer, c.outer)
	if err != nil {
		return serr("not-well-formed", "")
	}
	if el.Attr("type") != "" {
		return nil
	}
	receiving, originating, id := el.Attr("from"), el.Attr("to"), el.Attr("id")
	if !c.srv.Router.IsLocal(originating) {
		return c.write(dialbackError("verify", originating, receiving, id, "cancel", stanza.ItemNotFound))
	}
	want := dialbackKey(c.srv.secret, receiving, originating, id)
	typ := "invalid"
	if hmac.Equal([]byte(want), []byte(strings.TrimSpace(el.Text()))) {
		typ = "valid"
	}
	b := []byte("<db:verify from='")
	b = xmlstream.EscapeAttr(b, originating)
	b = append(b, "' to='"...)
	b = xmlstream.EscapeAttr(b, receiving)
	b = append(b, "' id='"...)
	b = xmlstream.EscapeAttr(b, id)
	b = append(b, "' type='"+typ+"'/>"...)
	return c.write(b)
}

func dialbackResult(from, to, typ string) []byte {
	b := []byte("<db:result from='")
	b = xmlstream.EscapeAttr(b, from)
	b = append(b, "' to='"...)
	b = xmlstream.EscapeAttr(b, to)
	return append(b, "' type='"+typ+"'/>"...)
}

func dialbackError(name, from, to, id, errType, cond string) []byte {
	b := []byte("<db:" + name + " from='")
	b = xmlstream.EscapeAttr(b, from)
	b = append(b, "' to='"...)
	b = xmlstream.EscapeAttr(b, to)
	if id != "" {
		b = append(b, "' id='"...)
		b = xmlstream.EscapeAttr(b, id)
	}
	b = append(b, "' type='error'><error type='"+errType+"'><"+cond+" xmlns='"+nsStanzas+"'/></error></db:"+name+">"...)
	return b
}
