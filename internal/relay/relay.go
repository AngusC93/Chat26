// Package relay carries a web client's XMPP session to another server's
// client port, for accounts the browser cannot reach directly: servers
// without WebSocket, or whose certificate the browser does not trust.
//
// The protocol (urn:xmppd:relay:0) is xmppd's own:
//
//  1. A signed-in user of this server asks for a ticket over their own XMPP
//     session: <iq type='set'><ticket xmlns='urn:xmppd:relay:0'
//     domain='example.org' host='xmpp.example.org' port='5222'/></iq>
//     (host and port optional: SRV is used without them). The answer holds
//     a single-use ticket, valid for a minute, bound to that user and
//     destination.
//  2. The client opens a WebSocket to /xmpp-relay (subprotocol xmpp) and
//     sends <relay xmlns='urn:xmppd:relay:0' ticket='…'/> as its first
//     frame. The ticket travels in a frame, so it is never in access logs.
//  3. The relay answers <ready/> once it has connected and secured TLS to
//     the destination, or <failure>reason</failure> and closes.
//  4. From then on the WebSocket carries RFC 7395 framing as it would to
//     the destination itself. The relay translates it to and from the TCP
//     stream, and negotiates STARTTLS on the client's behalf.
//
// The relay can read the session: it terminates TLS. Messages encrypted end
// to end (OMEMO) stay private; SCRAM keeps the password itself from it.
package relay

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"xmppd/internal/config"
	"xmppd/internal/jid"
	"xmppd/internal/obs"
	"xmppd/internal/s2s"
)

// NS is the relay protocol namespace, also advertised in disco#info.
const NS = "urn:xmppd:relay:0"

// Path is the relay's WebSocket endpoint on the HTTPS listener.
const Path = "/xmpp-relay"

// TicketTTL is how long a ticket stays valid.
const TicketTTL = time.Minute

// Dest is where a relayed session goes.
type Dest struct {
	// Domain is the account's XMPP domain. The destination's certificate is
	// checked against it.
	Domain string
	// Host and Port, when set, are dialled instead of looking up SRV
	// records for Domain. Host may be a name or an IP address.
	Host string
	Port int
	// DirectTLS asks for TLS on connect (XEP-0368) rather than STARTTLS.
	// Port 5223 implies it.
	DirectTLS bool
}

func (d Dest) String() string {
	if d.Host == "" {
		return d.Domain
	}
	s := d.Domain + " via " + net.JoinHostPort(d.Host, strconv.Itoa(d.Port))
	if d.direct() {
		s += " (TLS)"
	}
	return s
}

func (d Dest) direct() bool { return d.DirectTLS || d.Port == 5223 }

// Errors from Issue, which the caller maps to stanza errors.
var (
	ErrDisabled   = errors.New("the relay is switched off")
	ErrBadDest    = errors.New("not a valid destination")
	ErrNotAllowed = errors.New("destination not allowed")
	ErrLimit      = errors.New("too many relayed connections")
)

// Resolver looks up the destination; *s2s.Resolver satisfies it.
type Resolver interface {
	LookupSRV(ctx context.Context, service, proto, name string) ([]s2s.SRV, error)
	LookupIP(ctx context.Context, host string) ([]netip.Addr, error)
}

// Metrics are the relay's instruments.
type Metrics struct {
	Connections obs.Gauge
	Bytes       obs.Counter
	Refused     obs.Counter
}

// Service issues tickets and serves /xmpp-relay.
type Service struct {
	Config   *config.Holder
	Resolver Resolver
	// Dial opens TCP connections; nil uses net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// OriginAllowed is the WebSocket origin check shared with
	// /xmpp-websocket.
	OriginAllowed func(*http.Request) bool
	// Admit refuses banned users and addresses; nil admits everyone.
	Admit func(user string, ip netip.Addr) error
	// Audit records each relayed connection; optional.
	Audit func(actor, action, target string, details map[string]any)
	// Local reports whether ip is an address of this host, so the relay
	// never loops back into Chat26's own listeners; nil uses the
	// interface addresses.
	Local func(ip netip.Addr) bool
	Log   *slog.Logger

	Metrics Metrics

	mu      sync.Mutex
	tickets map[string]*ticket
	conns   map[string]*conn
	now     func() time.Time
}

type ticket struct {
	user    string
	dest    Dest
	expires time.Time
}

func (s *Service) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// Enabled reports whether the relay is switched on.
func (s *Service) Enabled() bool {
	return s != nil && s.Config.Load().ChatClient.Relay.Enabled
}

// Issue returns a ticket for user (a bare JID) to reach d.
func (s *Service) Issue(user string, d Dest) (string, error) {
	cfg := s.Config.Load().ChatClient.Relay
	if !cfg.Enabled {
		return "", ErrDisabled
	}
	if err := checkDest(&d, cfg); err != nil {
		return "", err
	}
	now := s.clock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tickets == nil {
		s.tickets = map[string]*ticket{}
	}
	used := 0
	for k, t := range s.tickets {
		switch {
		case !now.Before(t.expires):
			delete(s.tickets, k)
		case t.user == user:
			used++
		}
	}
	for _, c := range s.conns {
		if c.user == user {
			used++
		}
	}
	if used >= cfg.Limit() {
		return "", ErrLimit
	}
	b := make([]byte, 32)
	rand.Read(b)
	id := base64.RawURLEncoding.EncodeToString(b)
	s.tickets[id] = &ticket{user: user, dest: d, expires: now.Add(TicketTTL)}
	return id, nil
}

// redeem consumes a ticket.
func (s *Service) redeem(id string) (*ticket, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tickets[id]
	if !ok {
		return nil, false
	}
	delete(s.tickets, id)
	if !s.clock().Before(t.expires) {
		return nil, false
	}
	return t, true
}

// checkDest normalises d and checks what can be checked before dialling:
// the domain, the port, and that a named host is on the allow-list.
// Addresses are checked again when dialled.
func checkDest(d *Dest, cfg config.RelayConfig) error {
	dom, err := jid.Parse(strings.ToLower(d.Domain))
	if err != nil || !dom.IsDomain() {
		return ErrBadDest
	}
	d.Domain = dom.String()
	d.Host = strings.ToLower(strings.TrimSuffix(d.Host, "."))
	if d.Host == "" {
		if d.Port != 0 {
			return ErrBadDest
		}
		// SRV targets are checked when dialled; the domain or the target
		// must be allowed.
		return nil
	}
	if strings.HasPrefix(d.Host, "[") && strings.HasSuffix(d.Host, "]") {
		d.Host = d.Host[1 : len(d.Host)-1]
	}
	if d.Port == 0 {
		d.Port = 5222
		if d.DirectTLS {
			d.Port = 5223
		}
	}
	if !portAllowed(cfg, d.Port) {
		return ErrNotAllowed
	}
	if ip, err := netip.ParseAddr(d.Host); err == nil {
		if !ipListed(cfg, ip.Unmap()) {
			return ErrNotAllowed
		}
		return nil
	}
	if !config.ValidRelayDestination(d.Host) || strings.HasPrefix(d.Host, "*.") {
		return ErrBadDest
	}
	if !nameListed(cfg, d.Host) && !nameListed(cfg, d.Domain) {
		return ErrNotAllowed
	}
	return nil
}

// --- the connections, for the admin console ---

// Info describes a relayed connection.
type Info struct {
	ID        string
	User      string
	IP        netip.Addr
	Dest      string
	Address   string // the address dialled
	Started   time.Time
	BytesUp   uint64 // client to destination
	BytesDown uint64 // destination to client
}

// List returns the open relayed connections, oldest first.
func (s *Service) List() []Info {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	out := make([]Info, 0, len(s.conns))
	for _, c := range s.conns {
		out = append(out, c.info())
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Started.Before(out[j].Started) })
	return out
}

// Close ends one relayed connection.
func (s *Service) Close(id, reason string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	c := s.conns[id]
	s.mu.Unlock()
	if c == nil {
		return false
	}
	c.end("policy-violation", reason)
	return true
}

// CloseWhere ends every relayed connection matching f, and withdraws the
// matching user's tickets. It returns how many connections it ended.
func (s *Service) CloseWhere(f func(user string, ip netip.Addr) bool, reason string) int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	var ending []*conn
	for _, c := range s.conns {
		if f(c.user, c.ip) {
			ending = append(ending, c)
		}
	}
	for k, t := range s.tickets {
		if f(t.user, netip.Addr{}) {
			delete(s.tickets, k)
		}
	}
	s.mu.Unlock()
	for _, c := range ending {
		c.end("policy-violation", reason)
	}
	return len(ending)
}

// CloseUser ends the relayed connections of a bare JID.
func (s *Service) CloseUser(bare, reason string) int {
	return s.CloseWhere(func(user string, _ netip.Addr) bool { return strings.EqualFold(user, bare) }, reason)
}

func newConnID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}
