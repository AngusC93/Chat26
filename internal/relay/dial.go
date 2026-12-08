package relay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"xmppd/internal/certs"

	"xmppd/internal/config"
)

// dialTimeout bounds each TCP attempt; the whole connect is bounded by the
// caller's context.
const dialTimeout = 5 * time.Second

func portAllowed(cfg config.RelayConfig, port int) bool {
	return slices.Contains(cfg.PortList(), port)
}

// ipListed reports whether an IP or CIDR entry names ip. Only such an entry
// opens private, loopback and link-local addresses.
func ipListed(cfg config.RelayConfig, ip netip.Addr) bool {
	for _, e := range cfg.Allowed {
		if p, err := netip.ParsePrefix(e); err == nil && p.Contains(ip) {
			return true
		}
		if a, err := netip.ParseAddr(e); err == nil && a.Unmap() == ip {
			return true
		}
	}
	return false
}

// nameListed reports whether a host name or *.domain entry matches name.
func nameListed(cfg config.RelayConfig, name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, e := range cfg.Allowed {
		e = strings.ToLower(e)
		if _, err := netip.ParsePrefix(e); err == nil {
			continue
		}
		if suffix, ok := strings.CutPrefix(e, "*."); ok {
			if strings.HasSuffix(name, "."+suffix) {
				return true
			}
		} else if name == e {
			return true
		}
	}
	return false
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// tunnelled are IPv6 ranges that carry an IPv4 address (NAT64, 6to4,
// Teredo), which a translator on the path could turn into a private one.
var tunnelled = []netip.Prefix{
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2001::/32"),
}

// public reports whether ip may be reached through a host name entry: not
// loopback, link-local, private, shared (CGNAT), multicast, unspecified or
// an IPv6 form of an IPv4 address.
func public(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || cgnat.Contains(ip) {
		return false
	}
	for _, p := range tunnelled {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// allowed decides whether to dial ip, reached through the given names (the
// destination host, or the domain and its SRV target).
func (s *Service) allowed(cfg config.RelayConfig, ip netip.Addr, port int, names ...string) error {
	ip = ip.Unmap()
	if s.isLocal(ip) && s.ownPort(port) {
		return fmt.Errorf("%s is this server's own listener", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	}
	if !portAllowed(cfg, port) {
		return fmt.Errorf("port %d is not allowed", port)
	}
	if ipListed(cfg, ip) {
		return nil
	}
	named := slices.ContainsFunc(names, func(n string) bool { return n != "" && nameListed(cfg, n) })
	switch {
	case !named:
		return fmt.Errorf("%s is not allowed", ip)
	case !public(ip):
		return fmt.Errorf("%s resolves to %s, which needs an explicit address or range", names[0], ip)
	}
	return nil
}

func (s *Service) isLocal(ip netip.Addr) bool {
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	if s.Local != nil {
		return s.Local(ip)
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Unmap() == ip {
			return true
		}
	}
	return false
}

// ownPort reports whether port is one of Chat26's listener ports.
func (s *Service) ownPort(port int) bool {
	l := s.Config.Load().Server.Listeners
	for _, a := range []string{l.C2S, l.C2SDirectTLS, l.S2S, l.S2SDirectTLS, l.HTTPS, l.Component} {
		if _, p, err := net.SplitHostPort(a); err == nil && p == strconv.Itoa(port) {
			return true
		}
	}
	return false
}

// target is one place to try.
type target struct {
	host   string
	port   int
	direct bool
	names  []string // the names that may allow it
}

// targets lists where to try, in order.
func (s *Service) targets(ctx context.Context, d Dest) []target {
	if d.Host != "" {
		return []target{{host: d.Host, port: d.Port, direct: d.direct(), names: []string{d.Host, d.Domain}}}
	}
	var ts []target
	for _, svc := range []struct {
		name   string
		direct bool
	}{{"xmpps-client", true}, {"xmpp-client", false}} {
		recs, err := s.Resolver.LookupSRV(ctx, svc.name, "tcp", d.Domain)
		if err != nil {
			continue
		}
		for _, r := range recs {
			ts = append(ts, target{host: r.Target, port: int(r.Port), direct: svc.direct, names: []string{r.Target, d.Domain}})
		}
	}
	if len(ts) == 0 {
		ts = append(ts, target{host: d.Domain, port: 5222, names: []string{d.Domain}})
	}
	return ts
}

// connect dials d and secures the connection with TLS 1.3, checking the
// certificate against the XMPP domain. It returns the connection, whether
// TLS is already on (Direct TLS), and the address it reached. A STARTTLS
// connection is returned in the clear; the caller negotiates it.
func (s *Service) connect(ctx context.Context, d Dest) (net.Conn, bool, string, error) {
	cfg := s.Config.Load().ChatClient.Relay
	var errs []error
	for _, t := range s.targets(ctx, d) {
		var ips []netip.Addr
		if ip, err := netip.ParseAddr(t.host); err == nil {
			ips = []netip.Addr{ip}
		} else {
			ips, err = s.Resolver.LookupIP(ctx, t.host)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", t.host, err))
				continue
			}
		}
		for _, ip := range ips {
			if err := s.allowed(cfg, ip, t.port, t.names...); err != nil {
				errs = append(errs, err)
				continue
			}
			// The checked address is dialled, so a second DNS answer cannot
			// swap it.
			addr := net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(t.port))
			dctx, cancel := context.WithTimeout(ctx, dialTimeout)
			c, err := s.dial(dctx, "tcp", addr)
			cancel()
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if !t.direct {
				return c, false, addr, nil
			}
			tc, err := s.handshake(ctx, c, d.Domain, true)
			if err != nil {
				c.Close()
				errs = append(errs, fmt.Errorf("%s: %w", addr, err))
				continue
			}
			return tc, true, addr, nil
		}
	}
	if len(errs) == 0 {
		errs = append(errs, errors.New("no address to try"))
	}
	return nil, false, "", errors.Join(errs...)
}

func (s *Service) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if s.Dial != nil {
		return s.Dial(ctx, network, addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// handshake runs the TLS client handshake for domain.
func (s *Service) handshake(ctx context.Context, c net.Conn, domain string, direct bool) (*tls.Conn, error) {
	conf, err := s.tlsConfig(domain, direct)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(c, conf)
	hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		return nil, err
	}
	return tc, nil
}

func (s *Service) tlsConfig(domain string, direct bool) (*tls.Config, error) {
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	if f := s.Config.Load().ChatClient.Relay.CAFile; f != "" {
		pem, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("relay ca_file: %w", err)
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("relay ca_file: no certificates in %s", f)
		}
	}
	conf := &tls.Config{ServerName: domain, RootCAs: roots, MinVersion: tls.VersionTLS13, CurvePreferences: certs.CurvePreferences}
	if direct {
		conf.NextProtos = []string{"xmpp-client"} // XEP-0368
	}
	return conf, nil
}
