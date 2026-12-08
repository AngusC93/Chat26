// Package s2s implements server-to-server streams (RFC 6120 federation):
// TLS 1.3 only, with STARTTLS or Direct TLS (XEP-0368); authentication by
// certificate (SASL EXTERNAL, XEP-0344) or dialback (XEP-0220) where policy
// allows; bidirectional streams (XEP-0288); SRV and address records cached
// for their TTL; and Happy Eyeballs dialing.
//
// Links stay open while in use (closing after federation.idle_timeout of
// silence), so a conversation pays the connection cost once.
package s2s

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"xmppd/internal/certs"
	"xmppd/internal/config"
	"xmppd/internal/limits"
	"xmppd/internal/obs"
	"xmppd/internal/router"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// How a link was authenticated.
const (
	AuthPKIX     = "certificate" // the peer's certificate (SASL EXTERNAL, or dialback skipped per XEP-0344)
	AuthDialback = "dialback"    // XEP-0220 verification through DNS
)

const (
	// maxPending bounds stanzas waiting for a link to be established.
	maxPending = 1000
	// failureBackoff is how long a domain that could not be reached is not retried.
	failureBackoff = 15 * time.Second
	keepalive      = 60 * time.Second
	sweepInterval  = 5 * time.Second
)

// TLSFailures counts failed TLS handshakes and certificate rejections
// (s2s_tls_handshake_failures{reason}).
type TLSFailures struct {
	Version     obs.Counter // the peer does not support TLS 1.3
	Certificate obs.Counter // a certificate was not valid and policy required one
	Other       obs.Counter
}

// Metrics are the federation measurements.
type Metrics struct {
	Ingress, Egress  obs.Histogram
	LinksIn          obs.Gauge
	LinksOut         obs.Gauge
	ConnectFailures  obs.Counter
	DialbackVerified obs.Counter
	DialbackFailures obs.Counter
	TLSFailures      TLSFailures
}

// Server manages links to other servers. It is the router's Remote.
type Server struct {
	Config   *config.Holder
	Certs    *certs.Store
	Router   *router.Router
	Log      *slog.Logger
	Resolver *Resolver
	Verifier *Verifier
	// Bans, if set, refuses connections from banned addresses.
	Bans *limits.Bans
	// Dial opens TCP connections; tests replace it.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)

	NegotiationTimeout time.Duration // inbound streams must authenticate within this
	ConnectTimeout     time.Duration // outbound: DNS, TCP, TLS and authentication

	Metrics Metrics

	secret []byte // dialback keys; per process, since keys only need to outlive one handshake

	mu sync.RWMutex

	retryMu sync.Mutex
	retried map[*stanza.Stanza]struct{} // resent after a link dropped (XEP-0198)
	routes  map[pair]*conn
	pending map[pair][]*stanza.Stanza
	failed  map[string]time.Time // remote domain → do not retry before
	all     map[*conn]struct{}
	closing bool
	wg      sync.WaitGroup
}

// New creates the federation service and makes it r's Remote.
func New(cfg *config.Holder, cs *certs.Store, r *router.Router, log *slog.Logger) (*Server, error) {
	v, err := NewVerifier(cfg.Load().TLS.ExtraRootsFile)
	if err != nil {
		return nil, err
	}
	s := &Server{
		Config: cfg, Certs: cs, Router: r, Log: log.With("component", "s2s"),
		Resolver: NewResolver(), Verifier: v, Dial: (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext,
		NegotiationTimeout: 30 * time.Second, ConnectTimeout: 30 * time.Second,
		secret: make([]byte, 32),
		routes: map[pair]*conn{}, retried: map[*stanza.Stanza]struct{}{}, pending: map[pair][]*stanza.Stanza{}, failed: map[string]time.Time{}, all: map[*conn]struct{}{},
	}
	rand.Read(s.secret)
	r.Remote = s
	cfg.OnChange(func(old, cur *config.Snapshot) { s.configChanged(old, cur) })
	return s, nil
}

func (s *Server) decoderLimits() xmlstream.Limits {
	l := xmlstream.DefaultLimits
	l.MaxElementBytes = s.Config.Load().Limits.MaxStanzaBytesS2S
	return l
}

// policy returns "" if federation with domain is allowed, or the stanza
// error condition to refuse it with.
func (s *Server) policy(cfg *config.Snapshot, domain string) string {
	f := cfg.Federation
	switch {
	case !f.Enabled:
		return stanza.ServiceUnavailable
	case slices.Contains(f.DenyDomains, domain):
		return stanza.PolicyViolation
	case len(f.AllowDomains) > 0 && !slices.Contains(f.AllowDomains, domain):
		return stanza.PolicyViolation
	}
	return ""
}

func (s *Server) requiresValidCert(cfg *config.Snapshot, domain string) bool {
	return slices.Contains(cfg.Federation.RequireValidCerts, domain)
}

// Send implements router.Remote.
func (s *Server) Send(st *stanza.Stanza) string {
	p := pair{local: st.From.Domain(), remote: st.To.Domain()}
	if cond := s.policy(s.Config.Load(), p.remote); cond != "" {
		return cond
	}
	s.mu.RLock()
	c := s.routes[p]
	s.mu.RUnlock()
	if c != nil {
		return c.enqueue(st)
	}

	s.mu.Lock()
	if c := s.routes[p]; c != nil { // established meanwhile
		s.mu.Unlock()
		return c.enqueue(st)
	}
	if until, ok := s.failed[p.remote]; ok && time.Now().Before(until) {
		s.mu.Unlock()
		return stanza.RemoteServerNotFound
	}
	if s.closing {
		s.mu.Unlock()
		return stanza.RemoteServerTimeout
	}
	q, connecting := s.pending[p]
	if len(q) >= maxPending {
		s.mu.Unlock()
		return stanza.ResourceConstraint
	}
	s.pending[p] = append(q, st)
	s.mu.Unlock()
	if !connecting {
		go s.connect(p)
	}
	return ""
}

// connect establishes a link for p and hands it the stanzas queued meanwhile.
func (s *Server) connect(p pair) {
	ctx, cancel := context.WithTimeout(context.Background(), s.ConnectTimeout)
	defer cancel()
	start := time.Now()
	c, err := s.connectOut(ctx, p, purposeLink)

	s.mu.Lock()
	q := s.pending[p]
	delete(s.pending, p)
	if err != nil {
		s.failed[p.remote] = time.Now().Add(failureBackoff)
		s.mu.Unlock()
		s.Metrics.ConnectFailures.Inc()
		s.Log.Warn("could not connect to server", "remote", p.remote, "local", p.local, "err", err, "bounced", len(q))
		cond := stanza.RemoteServerNotFound
		if errors.Is(err, context.DeadlineExceeded) {
			cond = stanza.RemoteServerTimeout
		}
		for _, st := range q {
			s.Router.Bounce(st, cond)
		}
		return
	}
	delete(s.failed, p.remote)
	route := s.routes[p]
	if route == nil {
		route = c
	}
	// Enqueue under the lock so stanzas sent from now on queue behind these.
	var bounce []*stanza.Stanza
	var conds []string
	for _, st := range q {
		if cond := route.enqueue(st); cond != "" {
			bounce, conds = append(bounce, st), append(conds, cond)
		}
	}
	s.mu.Unlock()
	for i, st := range bounce {
		s.Router.Bounce(st, conds[i])
	}
	s.Log.Debug("server link ready", "remote", p.remote, "took", time.Since(start), "queued", len(q))
}

// addRoute makes c the link for stanzas to p.remote, unless one exists. A
// connection that has already been removed (e.g. a dialback check finishing
// after it closed) is never added.
func (s *Server) addRoute(p pair, c *conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.removed {
		return
	}
	if old := s.routes[p]; old == nil || old.isClosed() {
		s.routes[p] = c
	}
}

func (c *conn) isClosed() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

func (s *Server) linkUp(c *conn) {
	if c.dir == dirIn {
		s.Metrics.LinksIn.Inc()
	} else {
		s.Metrics.LinksOut.Inc()
	}
}

// removeConn forgets a closed connection.
func (s *Server) removeConn(c *conn) {
	s.mu.Lock()
	c.removed = true
	for p, r := range s.routes {
		if r == c {
			delete(s.routes, p)
		}
	}
	s.mu.Unlock()
	if c.established.Load() {
		if c.dir == dirIn {
			s.Metrics.LinksIn.Dec()
		} else {
			s.Metrics.LinksOut.Dec()
		}
		c.log.Info("server link closed", "in", c.stanzasIn.Load(), "out", c.stanzasOut.Load())
	}
}

// tlsFailure counts and logs a failed handshake. domain may be unknown ("").
func (s *Server) tlsFailure(err error, domain string, c *conn) {
	msg := err.Error()
	reason := "other"
	switch {
	case strings.Contains(msg, "protocol version") || strings.Contains(msg, "unsupported versions"):
		reason = "version"
		s.Metrics.TLSFailures.Version.Inc()
	case strings.Contains(msg, "certificate"):
		reason = "certificate"
		s.Metrics.TLSFailures.Certificate.Inc()
	default:
		s.Metrics.TLSFailures.Other.Inc()
	}
	level := slog.LevelInfo
	if reason == "version" {
		level = slog.LevelWarn // an operator decision (TLS 1.3 only) is costing federation
	}
	c.log.Log(context.Background(), level, "server TLS handshake failed", "domain", domain, "reason", reason, "err", err)
}

// configChanged applies a new configuration: links to domains that are no
// longer allowed are closed, and the extra trusted CAs are reloaded.
func (s *Server) configChanged(old, cur *config.Snapshot) {
	if old.TLS.ExtraRootsFile != cur.TLS.ExtraRootsFile {
		if err := s.Verifier.SetExtraRoots(cur.TLS.ExtraRootsFile, false); err != nil {
			s.Log.Error("could not load extra trusted CAs; keeping the previous ones", "err", err)
		}
	}
	s.mu.Lock()
	clear(s.failed) // e.g. a new static route deserves an immediate try
	conns := make([]*conn, 0, len(s.all))
	for c := range s.all {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		for p := range c.pairs() {
			if s.policy(cur, p.remote) != "" {
				c.log.Info("closing server link: federation with this domain is no longer allowed", "remote", p.remote)
				c.terminate("policy-violation", "")
				break
			}
		}
		if c.dir == dirOut && s.policy(cur, c.remote) != "" {
			c.terminate("policy-violation", "")
		}
	}
}

// ReloadTrust re-reads the extra trusted CA file (e.g. on SIGHUP).
func (s *Server) ReloadTrust() error {
	return s.Verifier.SetExtraRoots(s.Config.Load().TLS.ExtraRootsFile, true)
}

func (s *Server) track(c *conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false
	}
	s.all[c] = struct{}{}
	s.wg.Add(1)
	return true
}

func (s *Server) untrack(c *conn) {
	s.mu.Lock()
	delete(s.all, c)
	s.mu.Unlock()
	s.wg.Done()
}

// ServeTCP accepts server connections on l until it is closed.
func (s *Server) ServeTCP(l net.Listener, directTLS bool) error {
	for {
		c, err := l.Accept()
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
		if s.Bans != nil {
			if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil && s.Bans.IP(ap.Addr()) != nil {
				c.Close()
				continue
			}
		}
		go s.handleIn(c, directTLS)
	}
}

// ListenAndServe starts the server-to-server listeners from the
// configuration the process started with, and maintains links until ctx ends.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ls := s.Config.Started().Server.Listeners
	errc := make(chan error, 2)
	var listeners []net.Listener
	defer func() {
		for _, l := range listeners {
			l.Close()
		}
	}()
	for _, l := range []struct {
		addr   string
		direct bool
	}{{ls.S2S, false}, {ls.S2SDirectTLS, true}} {
		if l.addr == "" {
			continue
		}
		ln, err := net.Listen("tcp", l.addr)
		if err != nil {
			return err
		}
		listeners = append(listeners, ln)
		s.Log.Info("listening", "addr", ln.Addr().String(), "service", "s2s", "direct_tls", l.direct)
		go func() { errc <- s.ServeTCP(ln, l.direct) }()
	}
	go s.sweep(ctx)
	select {
	case <-ctx.Done():
		s.Shutdown(5 * time.Second)
		return nil
	case err := <-errc:
		return err
	}
}

// sweep closes idle links and keeps quiet ones alive through NATs.
func (s *Server) sweep(ctx context.Context) {
	t := time.NewTicker(sweepInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.sweepOnce(now)
		}
	}
}

func (s *Server) sweepOnce(now time.Time) {
	idle := s.Config.Load().Federation.IdleTimeout.D()
	s.mu.RLock()
	conns := make([]*conn, 0, len(s.all))
	for c := range s.all {
		conns = append(conns, c)
	}
	s.mu.RUnlock()
	for _, c := range conns {
		if !c.established.Load() {
			continue
		}
		if now.Sub(time.Unix(0, c.lastActive.Load())) > idle {
			c.log.Debug("closing idle server link")
			c.terminate("", "")
			continue
		}
		if now.Sub(time.Unix(0, c.lastWrite.Load())) > keepalive {
			c.write([]byte(" ")) // whitespace keepalive (RFC 6120 §4.6.1)
		}
	}
}

// Shutdown closes every link with <system-shutdown/> and waits up to timeout.
func (s *Server) Shutdown(timeout time.Duration) {
	s.mu.Lock()
	s.closing = true
	conns := make([]*conn, 0, len(s.all))
	for c := range s.all {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		c.terminate("system-shutdown", "")
	}
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(timeout):
		s.Log.Warn("s2s shutdown timed out with links still open")
	}
}

// --- admin view ---

// Link describes one server-to-server connection for the admin API.
type Link struct {
	ID        string `json:"id"`
	Direction string `json:"direction"` // in | out
	Local     string `json:"local"`
	Remote    string `json:"remote"`
	// Domains are the remote domains authenticated on this link, with how.
	Domains     []LinkDomain `json:"domains"`
	Established bool         `json:"established"`
	Bidi        bool         `json:"bidi"`
	DirectTLS   bool         `json:"direct_tls"`
	TLSVersion  string       `json:"tls_version"`
	Cipher      string       `json:"cipher"`
	// CertValid reports whether the peer's certificate is valid for Remote.
	CertValid  bool      `json:"cert_valid"`
	Addr       string    `json:"addr"`
	Since      time.Time `json:"since"`
	LastActive time.Time `json:"last_active"`
	StanzasIn  uint64    `json:"stanzas_in"`
	StanzasOut uint64    `json:"stanzas_out"`
	// SM reports XEP-0198 acks on this link; Unacked counts stanzas sent
	// but not yet acknowledged (outbound only).
	SM      bool `json:"sm"`
	Unacked int  `json:"unacked"`
}

// LinkDomain is a remote domain authenticated on a link.
type LinkDomain struct {
	Local  string `json:"local"`
	Remote string `json:"remote"`
	Method string `json:"method"` // certificate | dialback
}

// Links lists the current connections, newest first.
func (s *Server) Links() []Link {
	s.mu.RLock()
	conns := make([]*conn, 0, len(s.all))
	for c := range s.all {
		conns = append(conns, c)
	}
	s.mu.RUnlock()
	out := make([]Link, 0, len(conns))
	for _, c := range conns {
		l := Link{ID: c.id, Direction: c.dir.String(), Established: c.established.Load(), DirectTLS: c.directTLS,
			Addr: c.raw.RemoteAddr().String(), Since: c.since, LastActive: time.Unix(0, c.lastActive.Load()),
			StanzasIn: c.stanzasIn.Load(), StanzasOut: c.stanzasOut.Load(), Domains: []LinkDomain{}}
		c.mu.Lock()
		l.Local, l.Remote, l.Bidi = c.local, c.remote, c.bidi
		if c.sm != nil {
			c.sm.mu.Lock()
			l.SM, l.Unacked = true, len(c.sm.unacked)
			c.sm.mu.Unlock()
		}
		secure, suite, method := c.secure, c.tls.CipherSuite, c.outMethod
		for p, how := range c.authed {
			l.Domains = append(l.Domains, LinkDomain{Local: p.local, Remote: p.remote, Method: how})
		}
		c.mu.Unlock()
		if method != "" {
			l.Domains = append(l.Domains, LinkDomain{Local: l.Local, Remote: l.Remote, Method: method})
		}
		if secure {
			l.TLSVersion = "TLS 1.3"
			l.Cipher = tls.CipherSuiteName(suite)
			if l.Remote != "" {
				l.CertValid = c.certValidFor(l.Remote)
			}
		}
		sort.Slice(l.Domains, func(i, j int) bool { return l.Domains[i].Remote < l.Domains[j].Remote })
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Since.After(out[j].Since) })
	return out
}

// Disconnect closes the link with the given id. It reports whether one was found.
func (s *Server) Disconnect(id string) bool {
	s.mu.RLock()
	var target *conn
	for c := range s.all {
		if c.id == id {
			target = c
		}
	}
	s.mu.RUnlock()
	if target == nil {
		return false
	}
	target.log.Info("server link disconnected by an administrator")
	target.terminate("policy-violation", "disconnected by an administrator")
	return true
}

// Summary is a snapshot of the federation counters.
type Summary struct {
	LinksIn          int64             `json:"links_in"`
	LinksOut         int64             `json:"links_out"`
	ConnectFailures  uint64            `json:"connect_failures"`
	DialbackVerified uint64            `json:"dialback_verified"`
	DialbackFailures uint64            `json:"dialback_failures"`
	TLSFailures      map[string]uint64 `json:"tls_failures"` // by reason: version, certificate, other
}

// Summary returns the current counters.
func (s *Server) Summary() Summary {
	m := &s.Metrics
	return Summary{
		LinksIn: m.LinksIn.Value(), LinksOut: m.LinksOut.Value(),
		ConnectFailures: m.ConnectFailures.Value(), DialbackVerified: m.DialbackVerified.Value(), DialbackFailures: m.DialbackFailures.Value(),
		TLSFailures: map[string]uint64{
			"version": m.TLSFailures.Version.Value(), "certificate": m.TLSFailures.Certificate.Value(), "other": m.TLSFailures.Other.Value(),
		},
	}
}
