// Package component accepts external components (XEP-0114): services such
// as gateways and bots that connect to the server, authenticate with a
// shared secret, and then send and receive stanzas for their own domain.
package component

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"xmppd/internal/config"
	"xmppd/internal/jid"
	"xmppd/internal/obs"
	"xmppd/internal/router"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// NS is the component stream's content namespace.
const NS = "jabber:component:accept"

const queueLen = 1024

// Service is the component listener and the routing for component domains.
type Service struct {
	Config *config.Holder
	Sealer *config.Sealer
	Router *router.Router
	Log    *slog.Logger
	// Refused keeps the listener closed ([security] refuse_components).
	Refused bool
	// NegotiationTimeout bounds the time from connect to handshake.
	NegotiationTimeout time.Duration
	// Stanzas counts stanzas from (In) and to (Out) components.
	In, Out obs.Counter

	mu    sync.Mutex
	conns map[string]*conn // domain -> the connected component
	all   map[*conn]struct{}
	wg    sync.WaitGroup
}

// Serves reports whether domain is a configured component.
func (s *Service) Serves(domain string) bool {
	_, ok := s.lookup(domain)
	return ok
}

func (s *Service) lookup(domain string) (config.ComponentConfig, bool) {
	for _, c := range s.Config.Load().Components {
		if c.Domain == domain {
			return c, true
		}
	}
	return config.ComponentConfig{}, false
}

// Handler returns the router's handler for a component domain, or nil if
// domain is not a component. Stanzas for a component that is not connected
// are bounced with service-unavailable.
func (s *Service) Handler(domain string) func(*stanza.Stanza) {
	if !s.Serves(domain) {
		return nil
	}
	return func(st *stanza.Stanza) {
		s.mu.Lock()
		c := s.conns[domain]
		s.mu.Unlock()
		if c == nil || !c.send(st) {
			s.Router.Bounce(st, stanza.ServiceUnavailable)
			return
		}
		s.Out.Add(1)
	}
}

// Connected lists the domains of connected components.
func (s *Service) Connected() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.conns))
	for d := range s.conns {
		out = append(out, d)
	}
	return out
}

// ListenAndServe serves the component listener, if one is configured,
// until ctx ends.
func (s *Service) ListenAndServe(ctx context.Context) error {
	addr := s.Config.Started().Server.Listeners.Component
	if addr != "" && s.Refused {
		s.Log.Error("not opening the component listener: refused by [security] refuse_components", "addr", addr)
		addr = ""
	}
	if addr == "" {
		<-ctx.Done()
		return nil
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	if host, _, _ := net.SplitHostPort(addr); host == "" || !isPrivate(host) {
		s.Log.Warn("the component listener is not on loopback; its streams are not encrypted", "addr", addr)
	}
	s.Log.Info("listening", "addr", l.Addr().String(), "service", "component")
	errc := make(chan error, 1)
	go func() { errc <- s.Serve(l) }()
	select {
	case <-ctx.Done():
		l.Close()
		s.Shutdown()
		return nil
	case err := <-errc:
		return err
	}
}

func isPrivate(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && (ip.IsLoopback() || ip.IsPrivate())
}

// Serve accepts component connections on l until it is closed.
func (s *Service) Serve(l net.Listener) error {
	for {
		nc, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return err
		}
		c := &conn{srv: s, nc: nc, out: make(chan *stanza.Stanza, queueLen), done: make(chan struct{}),
			log: s.Log.With("component_addr", nc.RemoteAddr().String())}
		s.mu.Lock()
		if s.all == nil {
			s.all = map[*conn]struct{}{}
		}
		s.all[c] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			c.run()
		}()
	}
}

// Shutdown closes every component stream.
func (s *Service) Shutdown() {
	s.mu.Lock()
	for c := range s.all {
		c.fail("system-shutdown", "")
	}
	s.mu.Unlock()
	s.wg.Wait()
}

type conn struct {
	srv       *Service
	nc        net.Conn
	log       *slog.Logger
	dec       *xmlstream.Decoder
	outer     []xmlstream.Binding
	domain    string
	id        string
	out       chan *stanza.Stanza
	done      chan struct{}
	closeOnce sync.Once
	writeMu   sync.Mutex
	headerOut bool // guarded by writeMu
}

type streamError struct{ cond, text string }

func (e *streamError) Error() string { return e.cond + ": " + e.text }

func (c *conn) run() {
	defer c.cleanup()
	c.dec = xmlstream.NewDecoder(c.nc, xmlstream.ModeStream, xmlstream.Limits{
		MaxElementBytes: c.srv.Config.Load().Limits.MaxStanzaBytesS2S, MaxDepth: 64, MaxAttrs: 64})
	timeout := c.srv.NegotiationTimeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	c.nc.SetReadDeadline(time.Now().Add(timeout))
	authed := false
	for {
		tok, err := c.dec.Next()
		if err != nil {
			var se *xmlstream.SyntaxError
			if errors.As(err, &se) {
				c.fail(se.Condition, se.Msg)
			}
			return
		}
		switch {
		case tok.Kind == xmlstream.KindStreamOpen:
			err = c.open(tok)
		case tok.Kind == xmlstream.KindStreamClose:
			c.writeRaw([]byte("</stream:stream>"))
			return
		case !c.opened():
			err = &streamError{"not-well-formed", "expected a stream header"}
		case !authed:
			if err = c.handshake(tok); err == nil {
				authed = true
				c.nc.SetReadDeadline(time.Time{})
				go c.writer()
			}
		default:
			err = c.stanza(tok)
		}
		var se *streamError
		if errors.As(err, &se) {
			c.fail(se.cond, se.text)
			return
		} else if err != nil {
			return
		}
	}
}

func (c *conn) open(tok *xmlstream.Token) error {
	if c.opened() {
		return &streamError{"not-well-formed", "stream restarted"}
	}
	c.outer = append(c.outer[:0], tok.NSDecls...)
	b := make([]byte, 12)
	rand.Read(b)
	c.id = hex.EncodeToString(b)
	to := tok.AttrString("to")
	hdr := []byte("<?xml version='1.0'?><stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='" + NS + "' id='" + c.id + "'")
	if j, err := jid.Parse(to); err == nil && j.IsDomain() {
		hdr = append(hdr, " from='"...)
		hdr = xmlstream.EscapeAttr(hdr, j.String())
		hdr = append(hdr, '\'')
		to = j.String()
	}
	c.writeMu.Lock()
	c.headerOut = true
	c.writeMu.Unlock()
	if err := c.writeRaw(append(hdr, '>')); err != nil {
		return err
	}
	defaultNS := ""
	for _, b := range tok.NSDecls {
		if b.Prefix == "" {
			defaultNS = b.URI
		}
	}
	if defaultNS != NS {
		return &streamError{"invalid-namespace", "content namespace must be " + NS}
	}
	if !c.srv.Serves(to) {
		c.log.Warn("component connection for an unknown domain", "domain", to)
		return &streamError{"host-unknown", ""}
	}
	c.domain = to
	return nil
}

func (c *conn) handshake(tok *xmlstream.Token) error {
	if tok.Local != "handshake" || tok.NS != NS {
		return &streamError{"not-authorized", "handshake required"}
	}
	el, err := xmlstream.ParseElement(tok.Raw, NS, c.outer)
	if err != nil {
		return &streamError{"not-well-formed", ""}
	}
	cfg, ok := c.srv.lookup(c.domain)
	if !ok {
		return &streamError{"host-unknown", ""}
	}
	secret, err := c.srv.Sealer.Open(cfg.Secret, "components["+c.domain+"].secret")
	if err != nil || secret == "" {
		c.log.Error("component secret cannot be read", "domain", c.domain, "err", err)
		return &streamError{"internal-server-error", ""}
	}
	sum := sha1.Sum([]byte(c.id + secret))
	want := hex.EncodeToString(sum[:])
	got := strings.ToLower(strings.TrimSpace(el.Text()))
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		c.log.Warn("component handshake failed", "domain", c.domain)
		return &streamError{"not-authorized", ""}
	}
	c.srv.mu.Lock()
	if old := c.srv.conns[c.domain]; old != nil {
		c.srv.mu.Unlock()
		c.log.Warn("component already connected", "domain", c.domain)
		return &streamError{"conflict", "this component is already connected"}
	}
	if c.srv.conns == nil {
		c.srv.conns = map[string]*conn{}
	}
	c.srv.conns[c.domain] = c
	c.srv.mu.Unlock()
	c.log = c.log.With("component", c.domain)
	c.log.Info("component connected")
	return c.writeRaw([]byte("<handshake/>"))
}

func (c *conn) stanza(tok *xmlstream.Token) error {
	if tok.NS != NS || !stanza.IsStanza(tok.Local) {
		return &streamError{"unsupported-stanza-type", ""}
	}
	from, err := jid.Parse(tok.AttrString("from"))
	if err != nil || from.Domain() != c.domain {
		return &streamError{"invalid-from", "stanzas must come from " + c.domain}
	}
	st, err := stanza.Build(tok, from, "", c.outer)
	if err != nil || st.To.Domain() == "" {
		if st != nil {
			if reply := st.ErrorReply(jid.MustParse(c.domain), "modify", stanza.JIDMalformed, ""); reply != nil {
				c.send(reply)
			}
			return nil
		}
		return &streamError{"improper-addressing", ""}
	}
	c.srv.In.Add(1)
	c.srv.Router.Route(st)
	return nil
}

// send queues a stanza for the component without blocking.
func (c *conn) send(st *stanza.Stanza) bool {
	select {
	case c.out <- st:
		return true
	case <-c.done:
		return false
	default:
		c.log.Warn("component queue full; closing")
		c.fail("resource-constraint", "too many stanzas queued")
		return false
	}
}

func (c *conn) writer() {
	for {
		select {
		case st := <-c.out:
			if err := c.writeRaw(st.Raw); err != nil {
				c.close()
				return
			}
		case <-c.done:
			return
		}
	}
}

func (c *conn) writeRaw(b []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.nc.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, err := c.nc.Write(b)
	return err
}

func (c *conn) opened() bool {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.headerOut
}

func (c *conn) fail(cond, text string) {
	b := []byte{}
	c.writeMu.Lock()
	if !c.headerOut {
		b = append(b, "<?xml version='1.0'?><stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='"+NS+"'>"...)
		c.headerOut = true
	}
	c.writeMu.Unlock()
	b = append(b, "<stream:error><"+cond+" xmlns='urn:ietf:params:xml:ns:xmpp-streams'/>"...)
	if text != "" {
		b = append(b, "<text xmlns='urn:ietf:params:xml:ns:xmpp-streams'>"...)
		b = xmlstream.EscapeText(b, text)
		b = append(b, "</text>"...)
	}
	b = append(b, "</stream:error></stream:stream>"...)
	_ = c.writeRaw(b)
	c.close()
}

func (c *conn) close() {
	c.closeOnce.Do(func() {
		close(c.done)
		c.nc.Close()
	})
}

// cleanup unregisters the component and bounces what was queued for it.
func (c *conn) cleanup() {
	c.close()
	s := c.srv
	s.mu.Lock()
	delete(s.all, c)
	registered := c.domain != "" && s.conns[c.domain] == c
	if registered {
		delete(s.conns, c.domain)
	}
	s.mu.Unlock()
	if registered {
		c.log.Info("component disconnected")
	}
	for {
		select {
		case st := <-c.out:
			s.Router.Bounce(st, stanza.ServiceUnavailable)
		default:
			return
		}
	}
}
