package s2s

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// SRV is one service record.
type SRV struct {
	Target   string // without the trailing dot
	Port     uint16
	Priority uint16
	Weight   uint16
}

// ErrNoService is returned for an SRV lookup whose only record has the target
// ".": the domain explicitly offers no such service (RFC 2782), so the caller
// must not fall back to the domain's address records.
var ErrNoService = errors.New("dns: service explicitly not available")

// errNotFound is a negative answer (NXDOMAIN or no records of the type).
var errNotFound = errors.New("dns: no such record")

// Resolver looks up SRV, A and AAAA records and caches answers for their TTL,
// clamped to [MinTTL, MaxTTL]. Negative answers are cached for NegTTL.
//
// It queries the nameservers from /etc/resolv.conf itself, because the
// standard library does not expose TTLs. If that fails it falls back to the
// standard resolver, caching for MinTTL.
type Resolver struct {
	Servers                []string // "host:port"; nil reads /etc/resolv.conf
	HostsFile              string   // consulted first for addresses; "" for /etc/hosts
	MinTTL, MaxTTL, NegTTL time.Duration
	Timeout                time.Duration // per query and server
	now                    func() time.Time

	once  sync.Once
	mu    sync.Mutex
	cache map[cacheKey]*cacheEntry

	hostsMu      sync.Mutex
	hosts        map[string][]netip.Addr
	hostsMod     time.Time
	hostsChecked time.Time
}

type cacheKey struct {
	name  string
	qtype dnsmessage.Type
}

type cacheEntry struct {
	ready   chan struct{} // closed once the lookup finishes; concurrent lookups wait on it
	expires time.Time
	srv     []SRV
	ips     []netip.Addr
	err     error
}

// NewResolver returns a Resolver with production defaults.
func NewResolver() *Resolver {
	return &Resolver{MinTTL: 30 * time.Second, MaxTTL: time.Hour, NegTTL: time.Minute, Timeout: 2 * time.Second}
}

func (r *Resolver) init() {
	r.once.Do(func() {
		r.cache = map[cacheKey]*cacheEntry{}
		if r.now == nil {
			r.now = time.Now
		}
		if r.Servers == nil {
			r.Servers = readResolvConf("/etc/resolv.conf")
		}
		if r.HostsFile == "" {
			r.HostsFile = "/etc/hosts"
		}
	})
}

// readResolvConf returns the nameserver addresses from a resolv.conf file.
func readResolvConf(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return []string{}
	}
	var out []string
	for line := range strings.Lines(string(b)) {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			if a, err := netip.ParseAddr(f[1]); err == nil {
				out = append(out, net.JoinHostPort(a.String(), "53"))
			}
		}
	}
	return out
}

// fromHosts returns host's addresses from the hosts file, which takes
// precedence over DNS as it does for the system resolver. The file is
// re-read when it changes (checked at most every 5 seconds).
func (r *Resolver) fromHosts(host string) []netip.Addr {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	r.hostsMu.Lock()
	defer r.hostsMu.Unlock()
	if now := time.Now(); now.Sub(r.hostsChecked) > 5*time.Second {
		r.hostsChecked = now
		if fi, err := os.Stat(r.HostsFile); err != nil {
			r.hosts = nil
		} else if !fi.ModTime().Equal(r.hostsMod) {
			r.hostsMod = fi.ModTime()
			r.hosts = readHosts(r.HostsFile)
		}
	}
	return r.hosts[host]
}

func readHosts(path string) map[string][]netip.Addr {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	out := map[string][]netip.Addr{}
	for line := range strings.Lines(string(b)) {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		a, err := netip.ParseAddr(f[0])
		if err != nil {
			continue
		}
		a = a.WithZone("")
		for _, name := range f[1:] {
			name = strings.ToLower(strings.TrimSuffix(name, "."))
			if !slices.Contains(out[name], a) {
				// IPv6 first, matching the order LookupIP gives DNS answers.
				if a.Is6() {
					out[name] = append([]netip.Addr{a}, out[name]...)
				} else {
					out[name] = append(out[name], a)
				}
			}
		}
	}
	return out
}

// LookupSRV returns the records for _service._proto.name sorted by priority
// and, within a priority, by descending weight.
func (r *Resolver) LookupSRV(ctx context.Context, service, proto, name string) ([]SRV, error) {
	e := r.lookup(ctx, cacheKey{"_" + service + "._" + proto + "." + name, dnsmessage.TypeSRV})
	return e.srv, e.err
}

// LookupIP returns the IPv6 and IPv4 addresses of host (both families are
// queried in parallel).
func (r *Resolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	r.init()
	if ips := r.fromHosts(host); len(ips) > 0 {
		return ips, nil
	}
	var wg sync.WaitGroup
	var a, aaaa *cacheEntry
	wg.Go(func() { a = r.lookup(ctx, cacheKey{host, dnsmessage.TypeA}) })
	wg.Go(func() { aaaa = r.lookup(ctx, cacheKey{host, dnsmessage.TypeAAAA}) })
	wg.Wait()
	ips := append(slices.Clone(aaaa.ips), a.ips...)
	if len(ips) == 0 {
		if a.err != nil && !errors.Is(a.err, errNotFound) {
			return nil, a.err
		}
		return nil, fmt.Errorf("dns: %s has no addresses: %w", host, errNotFound)
	}
	return ips, nil
}

func (r *Resolver) lookup(ctx context.Context, k cacheKey) *cacheEntry {
	r.init()
	k.name = strings.ToLower(strings.TrimSuffix(k.name, "."))
	r.mu.Lock()
	if e, ok := r.cache[k]; ok {
		select {
		case <-e.ready:
			if r.now().Before(e.expires) {
				r.mu.Unlock()
				return e
			}
		default: // in flight: wait for it
			r.mu.Unlock()
			select {
			case <-e.ready:
				return e
			case <-ctx.Done():
				return &cacheEntry{err: ctx.Err()}
			}
		}
	}
	e := &cacheEntry{ready: make(chan struct{})}
	r.cache[k] = e
	r.mu.Unlock()

	ttl := r.fill(ctx, k, e)
	e.expires = r.now().Add(ttl)
	close(e.ready)
	if ctx.Err() != nil && e.err != nil { // do not cache our own cancellation
		r.mu.Lock()
		if r.cache[k] == e {
			delete(r.cache, k)
		}
		r.mu.Unlock()
	}
	return e
}

// fill resolves k into e and returns how long the answer may be cached.
func (r *Resolver) fill(ctx context.Context, k cacheKey, e *cacheEntry) time.Duration {
	answers, ttl, err := r.query(ctx, k.name, k.qtype)
	if err != nil && !errors.Is(err, errNotFound) {
		return r.fallback(ctx, k, e)
	}
	if errors.Is(err, errNotFound) || len(answers) == 0 {
		e.err = errNotFound
		return r.NegTTL
	}
	for _, rr := range answers {
		switch b := rr.Body.(type) {
		case *dnsmessage.SRVResource:
			e.srv = append(e.srv, SRV{Target: strings.TrimSuffix(b.Target.String(), "."), Port: b.Port, Priority: b.Priority, Weight: b.Weight})
		case *dnsmessage.AResource:
			e.ips = append(e.ips, netip.AddrFrom4(b.A))
		case *dnsmessage.AAAAResource:
			e.ips = append(e.ips, netip.AddrFrom16(b.AAAA))
		}
	}
	e.err = finishSRV(k, e)
	return min(max(ttl, r.MinTTL), r.MaxTTL)
}

func finishSRV(k cacheKey, e *cacheEntry) error {
	if k.qtype != dnsmessage.TypeSRV {
		if len(e.ips) == 0 {
			return errNotFound
		}
		return nil
	}
	if len(e.srv) == 1 && (e.srv[0].Target == "" || e.srv[0].Target == ".") {
		e.srv = nil
		return ErrNoService
	}
	slices.SortStableFunc(e.srv, func(a, b SRV) int {
		if a.Priority != b.Priority {
			return int(a.Priority) - int(b.Priority)
		}
		return int(b.Weight) - int(a.Weight)
	})
	if len(e.srv) == 0 {
		return errNotFound
	}
	return nil
}

// fallback uses the standard library resolver, which hides TTLs.
func (r *Resolver) fallback(ctx context.Context, k cacheKey, e *cacheEntry) time.Duration {
	var err error
	switch k.qtype {
	case dnsmessage.TypeSRV:
		var recs []*net.SRV
		_, recs, err = net.DefaultResolver.LookupSRV(ctx, "", "", k.name)
		for _, s := range recs {
			e.srv = append(e.srv, SRV{Target: strings.TrimSuffix(s.Target, "."), Port: s.Port, Priority: s.Priority, Weight: s.Weight})
		}
	case dnsmessage.TypeA, dnsmessage.TypeAAAA:
		network := "ip4"
		if k.qtype == dnsmessage.TypeAAAA {
			network = "ip6"
		}
		e.ips, err = net.DefaultResolver.LookupNetIP(ctx, network, k.name)
		for i, a := range e.ips {
			e.ips[i] = a.Unmap()
		}
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		e.err = errNotFound
		return r.NegTTL
	}
	if err != nil {
		e.err = err
		return 0 // transient: do not cache
	}
	e.err = finishSRV(k, e)
	return r.MinTTL
}

// query asks each configured nameserver in turn. It returns the answer
// records of the requested type and their smallest TTL.
func (r *Resolver) query(ctx context.Context, name string, qtype dnsmessage.Type) ([]dnsmessage.Resource, time.Duration, error) {
	if len(r.Servers) == 0 {
		return nil, 0, errors.New("dns: no nameservers")
	}
	qname, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, 0, err
	}
	var errs []error
	for _, srv := range r.Servers {
		msg, err := r.exchange(ctx, srv, qname, qtype)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		switch msg.RCode {
		case dnsmessage.RCodeSuccess:
		case dnsmessage.RCodeNameError:
			return nil, 0, errNotFound
		default:
			errs = append(errs, fmt.Errorf("dns: %s from %s", msg.RCode, srv))
			continue
		}
		var out []dnsmessage.Resource
		ttl := time.Duration(-1)
		for _, a := range msg.Answers {
			if a.Header.Type != qtype {
				continue // e.g. the CNAME records of a chain
			}
			out = append(out, a)
			if d := time.Duration(a.Header.TTL) * time.Second; ttl < 0 || d < ttl {
				ttl = d
			}
		}
		if len(out) == 0 {
			return nil, 0, errNotFound
		}
		return out, ttl, nil
	}
	return nil, 0, errors.Join(errs...)
}

func (r *Resolver) exchange(ctx context.Context, server string, qname dnsmessage.Name, qtype dnsmessage.Type) (*dnsmessage.Message, error) {
	var idb [2]byte
	rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	b.EnableCompression()
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: qname, Type: qtype, Class: dnsmessage.ClassINET})
	b.StartAdditionals()
	var opt dnsmessage.ResourceHeader
	opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
	b.OPTResource(opt, dnsmessage.OPTResource{})
	q, err := b.Finish()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()

	msg, err := r.roundTrip(ctx, "udp", server, q, id, qname, qtype)
	if err == nil && msg.Truncated {
		msg, err = r.roundTrip(ctx, "tcp", server, q, id, qname, qtype)
	}
	return msg, err
}

func (r *Resolver) roundTrip(ctx context.Context, network, server string, q []byte, id uint16, qname dnsmessage.Name, qtype dnsmessage.Type) (*dnsmessage.Message, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	if network == "tcp" {
		q = append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
	}
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		var n int
		if network == "tcp" {
			var l [2]byte
			if _, err := io.ReadFull(c, l[:]); err != nil {
				return nil, err
			}
			n = int(binary.BigEndian.Uint16(l[:]))
			if _, err := io.ReadFull(c, buf[:n]); err != nil {
				return nil, err
			}
		} else if n, err = c.Read(buf); err != nil {
			return nil, err
		}
		var msg dnsmessage.Message
		if err := msg.Unpack(buf[:n]); err != nil {
			if network == "tcp" {
				return nil, err
			}
			continue // garbage datagram: keep waiting for the real answer
		}
		if msg.ID != id || !msg.Response || len(msg.Questions) != 1 ||
			!strings.EqualFold(msg.Questions[0].Name.String(), qname.String()) || msg.Questions[0].Type != qtype {
			if network == "tcp" {
				return nil, errors.New("dns: mismatched response")
			}
			continue // a stray or spoofed datagram
		}
		return &msg, nil
	}
}
