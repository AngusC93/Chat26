package relay

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"xmppd/internal/jid"
	"xmppd/internal/xmlstream"
)

const (
	nsTLS     = "urn:ietf:params:xml:ns:xmpp-tls"
	nsSASL    = "urn:ietf:params:xml:ns:xmpp-sasl"
	nsStreams = "urn:ietf:params:xml:ns:xmpp-streams"

	// ticketWait is how long the client has to send its ticket.
	ticketWait = 10 * time.Second
	// connectTimeout bounds dialling, TLS and the first stream header.
	connectTimeout = 20 * time.Second
	// idleTimeout ends a relayed connection with no traffic either way.
	idleTimeout  = 10 * time.Minute
	writeTimeout = 30 * time.Second
)

// conn is one relayed session.
type conn struct {
	s       *Service
	id      string
	user    string
	ip      netip.Addr
	dest    Dest
	addr    string
	started time.Time

	ws    *websocket.Conn
	wsMu  sync.Mutex
	tcp   net.Conn
	tcpMu sync.Mutex

	up, down atomic.Uint64
	idle     *time.Timer
	once     sync.Once
	done     chan struct{}
}

func (c *conn) info() Info {
	return Info{ID: c.id, User: c.user, IP: c.ip, Dest: c.dest.String(), Address: c.addr, Started: c.started,
		BytesUp: c.up.Load(), BytesDown: c.down.Load()}
}

// ServeHTTP serves the relay's WebSocket endpoint.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.Enabled() {
		http.NotFound(w, r)
		return
	}
	if s.OriginAllowed != nil && !s.OriginAllowed(r) {
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols: []string{"xmpp"},
		// Origins are checked above, as for /xmpp-websocket.
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}
	if ws.Subprotocol() != "xmpp" {
		ws.Close(websocket.StatusProtocolError, "the xmpp subprotocol is required")
		return
	}
	ip := netip.IPv6Unspecified()
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		ip = ap.Addr().Unmap()
	}

	ws.SetReadLimit(4096)
	ctx, cancel := context.WithTimeout(context.Background(), ticketWait)
	_, raw, err := ws.Read(ctx)
	cancel()
	if err != nil {
		ws.CloseNow()
		return
	}
	el, err := xmlstream.ParseElement(raw, "", nil)
	if err != nil || el.Space != NS || el.Local != "relay" {
		s.refuse(ws, "expected <relay xmlns='"+NS+"' ticket='…'/>")
		return
	}
	t, ok := s.redeem(el.Attr("ticket"))
	if !ok {
		s.refuse(ws, "unknown or expired ticket")
		return
	}
	if s.Admit != nil {
		if err := s.Admit(t.user, ip); err != nil {
			s.refuse(ws, err.Error())
			return
		}
	}

	cfg := s.Config.Load()
	lim := xmlstream.DefaultLimits
	if n := cfg.Limits.MaxStanzaBytesC2S; n > 0 {
		lim.MaxElementBytes = n
	}
	ctx, cancel = context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	tcp, secure, addr, err := s.connect(ctx, t.dest)
	if err != nil {
		s.log().Info("relay could not connect", "user", t.user, "dest", t.dest.String(), "err", err)
		s.refuse(ws, "could not connect to "+t.dest.String()+": "+err.Error())
		return
	}
	c := &conn{s: s, id: newConnID(), user: t.user, ip: ip, dest: t.dest, addr: addr, started: time.Now(),
		ws: ws, tcp: tcp, done: make(chan struct{})}
	if !s.register(c) {
		tcp.Close()
		s.refuse(ws, ErrLimit.Error())
		return
	}
	s.log().Info("relay connected", "user", t.user, "dest", t.dest.String(), "address", addr, "id", c.id)
	if s.Audit != nil {
		s.Audit(t.user, "relay.connect", t.dest.Domain, map[string]any{"destination": t.dest.String(), "address": addr, "ip": ip.String()})
	}
	if err := c.writeWS([]byte("<ready xmlns='" + NS + "'/>")); err != nil {
		c.end("", "")
		return
	}
	ws.SetReadLimit(int64(lim.MaxElementBytes) + 1024)
	c.run(ctx, secure, lim)
}

func (s *Service) refuse(ws *websocket.Conn, reason string) {
	s.Metrics.Refused.Inc()
	b := append([]byte("<failure xmlns='"+NS+"'>"), xmlstream.EscapeText(nil, reason)...)
	b = append(b, "</failure>"...)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws.Write(ctx, websocket.MessageText, b)
	ws.Close(websocket.StatusPolicyViolation, "")
}

func (s *Service) register(c *conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns == nil {
		s.conns = map[string]*conn{}
	}
	n := 0
	for _, o := range s.conns {
		if o.user == c.user {
			n++
		}
	}
	if n >= s.Config.Load().ChatClient.Relay.Limit() {
		return false
	}
	s.conns[c.id] = c
	s.Metrics.Connections.Inc()
	return true
}

func (s *Service) unregister(c *conn) {
	s.mu.Lock()
	delete(s.conns, c.id)
	s.mu.Unlock()
	s.Metrics.Connections.Dec()
}

// run negotiates the destination's stream for the client's first <open/>,
// then relays both ways until either side closes.
func (c *conn) run(ctx context.Context, secure bool, lim xmlstream.Limits) {
	defer c.end("", "")
	up := xmlstream.NewDecoder(&wsReader{c: c.ws}, xmlstream.ModeFramed, lim)
	down := xmlstream.NewDecoder(c.tcp, xmlstream.ModeStream, lim)

	// Everything up to the client's first <open/> and the destination's
	// answering header is bounded by the connect timeout.
	stop := context.AfterFunc(ctx, func() {
		if ctx.Err() == context.DeadlineExceeded {
			c.end("connection-timeout", "the destination did not answer in time")
		}
	})
	first, err := up.Next()
	if err != nil || first.NS != xmlstream.NSFraming || first.Local != "open" {
		stop()
		c.end("invalid-namespace", "expected <open/>")
		return
	}
	lang := first.AttrString("xml:lang")
	header, err := c.negotiate(down, secure, lang, streamFrom(first, c.dest.Domain))
	stop()
	if err != nil {
		c.s.log().Info("relay stream negotiation failed", "id", c.id, "err", err)
		c.end("remote-connection-failed", err.Error())
		return
	}
	if err := c.writeWS(openFrame(header)); err != nil {
		return
	}
	c.idle = time.AfterFunc(idleTimeout, func() { c.end("connection-timeout", "idle") })

	go c.pumpUp(up, lang)
	c.pumpDown(down, header.NSDecls)
}

// negotiate opens the destination's stream and, without Direct TLS, runs
// STARTTLS. It returns the stream header the client will see. from (the
// client's bare JID, or empty) is sent only once the stream is encrypted
// (RFC 6120 §4.7.1).
func (c *conn) negotiate(down *xmlstream.Decoder, secure bool, lang, from string) (*xmlstream.Token, error) {
	first := ""
	if secure {
		first = from
	}
	if err := c.writeTCP(streamHeader(c.dest.Domain, first, lang)); err != nil {
		return nil, err
	}
	tok, err := down.Next()
	if err != nil {
		return nil, err
	}
	if tok.Kind != xmlstream.KindStreamOpen {
		return nil, errors.New("the destination did not open a stream")
	}
	if secure {
		return copyToken(tok), nil
	}
	feats, err := down.Next()
	if err != nil {
		return nil, err
	}
	if feats.NS != xmlstream.NSStream || feats.Local != "features" || !feats.HasChild(nsTLS) {
		return nil, errors.New("the destination does not offer STARTTLS")
	}
	if err := c.writeTCP([]byte("<starttls xmlns='" + nsTLS + "'/>")); err != nil {
		return nil, err
	}
	tok, err = down.Next()
	if err != nil {
		return nil, err
	}
	if tok.NS != nsTLS || tok.Local != "proceed" {
		return nil, errors.New("the destination refused STARTTLS")
	}
	tc, err := c.s.handshake(context.Background(), c.tcp, c.dest.Domain, false)
	if err != nil {
		return nil, err
	}
	c.tcpMu.Lock()
	c.tcp = tc
	c.tcpMu.Unlock()
	if err := down.Reset(tc); err != nil {
		return nil, err
	}
	if err := c.writeTCP(streamHeader(c.dest.Domain, from, lang)); err != nil {
		return nil, err
	}
	tok, err = down.Next()
	if err != nil {
		return nil, err
	}
	if tok.Kind != xmlstream.KindStreamOpen {
		return nil, errors.New("the destination did not open a stream after TLS")
	}
	return copyToken(tok), nil
}

// pumpUp carries the client's frames to the destination.
func (c *conn) pumpUp(up *xmlstream.Decoder, lang string) {
	defer c.end("", "")
	for {
		tok, err := up.Next()
		if err != nil {
			return
		}
		c.touch()
		switch {
		case tok.NS == xmlstream.NSFraming && tok.Local == "open":
			// A stream restart after SASL.
			if l := tok.AttrString("xml:lang"); l != "" {
				lang = l
			}
			if c.writeTCP(streamHeader(c.dest.Domain, streamFrom(tok, c.dest.Domain), lang)) != nil {
				return
			}
		case tok.NS == xmlstream.NSFraming && tok.Local == "close":
			c.writeTCP([]byte("</stream:stream>"))
			return
		case tok.NS == nsTLS:
			c.end("unsupported-feature", "TLS is already negotiated by the relay")
			return
		default:
			el, err := xmlstream.ParseElement(tok.Raw, "", nil)
			if err != nil {
				c.end("not-well-formed", "")
				return
			}
			if c.writeTCP(el.Append(nil, xmlstream.NSClient)) != nil {
				return
			}
		}
	}
}

// pumpDown carries the destination's stream to the client as frames.
func (c *conn) pumpDown(down *xmlstream.Decoder, decls []xmlstream.Binding) {
	for {
		tok, err := down.Next()
		if err != nil {
			var se *xmlstream.SyntaxError
			if errors.As(err, &se) {
				c.end(se.Condition, "from the destination: "+se.Msg)
			}
			return
		}
		c.touch()
		switch tok.Kind {
		case xmlstream.KindStreamOpen:
			decls = copyToken(tok).NSDecls
			if c.writeWS(openFrame(tok)) != nil {
				return
			}
		case xmlstream.KindStreamClose:
			c.writeWS([]byte("<close xmlns='" + xmlstream.NSFraming + "'/>"))
			return
		default:
			el, err := xmlstream.ParseElement(tok.Raw, xmlstream.NSClient, decls)
			if err != nil {
				c.end("not-well-formed", "from the destination")
				return
			}
			if c.writeWS(el.Append(nil, "")) != nil {
				return
			}
			if tok.NS == nsSASL && tok.Local == "success" {
				down.Restart() // RFC 6120 §6.4.6; SASL2 does not restart
			}
		}
	}
}

// end closes the relayed session once. With a condition, the client first
// gets a stream error saying why.
func (c *conn) end(cond, text string) {
	c.once.Do(func() {
		c.s.unregister(c) // at once, so it is not listed or closed again
		if c.idle != nil {
			c.idle.Stop()
		}
		if cond != "" {
			b := []byte("<error xmlns='" + xmlstream.NSStream + "'><" + cond + " xmlns='" + nsStreams + "'/>")
			if text != "" {
				b = append(b, "<text xmlns='"+nsStreams+"'>"...)
				b = xmlstream.EscapeText(b, text)
				b = append(b, "</text>"...)
			}
			b = append(b, "</error>"...)
			c.writeWS(b)
			c.writeWS([]byte("<close xmlns='" + xmlstream.NSFraming + "'/>"))
			c.writeTCP([]byte("</stream:stream>"))
		}
		// The XMPP stream is closed by the frames above. No WebSocket close
		// handshake: it would wait for the read lock held by pumpUp.
		c.ws.CloseNow()
		c.tcpMu.Lock()
		c.tcp.Close()
		c.tcpMu.Unlock()
		close(c.done)
	})
}

func (c *conn) touch() {
	if c.idle != nil {
		c.idle.Reset(idleTimeout)
	}
}

func (c *conn) writeWS(b []byte) error {
	c.wsMu.Lock()
	defer c.wsMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
	defer cancel()
	if err := c.ws.Write(ctx, websocket.MessageText, b); err != nil {
		return err
	}
	c.down.Add(uint64(len(b)))
	c.s.Metrics.Bytes.Add(uint64(len(b)))
	return nil
}

func (c *conn) writeTCP(b []byte) error {
	c.tcpMu.Lock()
	defer c.tcpMu.Unlock()
	c.tcp.SetWriteDeadline(time.Now().Add(writeTimeout))
	if _, err := c.tcp.Write(b); err != nil {
		return err
	}
	c.up.Add(uint64(len(b)))
	c.s.Metrics.Bytes.Add(uint64(len(b)))
	return nil
}

// streamHeader opens the client stream to domain (RFC 6120 §4.2), from the
// account's bare JID when known (some servers offer FAST only then, XEP-0484).
func streamHeader(domain, from, lang string) []byte {
	if lang == "" {
		lang = "en"
	}
	b := []byte("<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='" + xmlstream.NSStream + "' to='")
	b = xmlstream.EscapeAttr(b, domain)
	if from != "" {
		b = append(b, "' from='"...)
		b = xmlstream.EscapeAttr(b, from)
	}
	b = append(b, "' version='1.0' xml:lang='"...)
	b = xmlstream.EscapeAttr(b, lang)
	return append(b, "'>"...)
}

// streamFrom is the from of the client's <open/> when it is a bare JID of an
// account at domain, the only from the relay passes on; otherwise empty.
func streamFrom(open *xmlstream.Token, domain string) string {
	j, err := jid.Parse(open.AttrString("from"))
	if err != nil || !j.IsBare() || j.Local() == "" {
		return ""
	}
	d, err := jid.Parse(domain)
	if err != nil || j.Domain() != d.Domain() {
		return ""
	}
	return j.String()
}

// openFrame turns the destination's stream header into an RFC 7395 <open/>.
func openFrame(header *xmlstream.Token) []byte {
	b := []byte("<open xmlns='" + xmlstream.NSFraming + "'")
	for _, a := range []string{"from", "id", "version", "xml:lang"} {
		if v := header.AttrString(a); v != "" {
			b = append(b, ' ')
			b = append(b, a...)
			b = append(b, "='"...)
			b = xmlstream.EscapeAttr(b, v)
			b = append(b, '\'')
		}
	}
	return append(b, "/>"...)
}

// copyToken keeps a header past the decoder's next call.
func copyToken(t *xmlstream.Token) *xmlstream.Token {
	c := *t
	c.Raw = append([]byte(nil), t.Raw...)
	c.Attrs = append([]xmlstream.Attr(nil), t.Attrs...)
	c.NSDecls = append([]xmlstream.Binding(nil), t.NSDecls...)
	return &c
}

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// wsReader reads WebSocket text messages as one byte stream; each message
// is one RFC 7395 frame.
type wsReader struct {
	c   *websocket.Conn
	cur io.Reader
}

func (w *wsReader) Read(p []byte) (int, error) {
	for {
		if w.cur == nil {
			typ, r, err := w.c.Reader(context.Background())
			if err != nil {
				return 0, io.EOF
			}
			if typ != websocket.MessageText {
				return 0, errors.New("binary WebSocket frames are not allowed")
			}
			w.cur = r
		}
		n, err := w.cur.Read(p)
		if err == io.EOF {
			w.cur = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}
