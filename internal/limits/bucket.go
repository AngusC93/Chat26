// Package limits provides rate limiting for abuse control.
package limits

import (
	"net/netip"
	"sync"
	"time"
)

// Bucket is a token bucket. It is not safe for concurrent use; each
// connection owns its own.
type Bucket struct {
	tokens float64
	last   time.Time
}

// Allow takes one token if available, refilling at rate tokens/s up to burst.
func (b *Bucket) Allow(now time.Time, rate float64, burst int) bool {
	if b.last.IsZero() {
		b.tokens, b.last = float64(burst), now
	}
	b.tokens = min(float64(burst), b.tokens+now.Sub(b.last).Seconds()*rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// PerIP rate-limits by client address (IPv6 grouped by /64).
type PerIP struct {
	mu      sync.Mutex
	buckets map[netip.Prefix]*Bucket
	sweep   time.Time
}

// Allow reports whether ip may take an action now.
func (p *PerIP) Allow(ip netip.Addr, rate float64, burst int) bool {
	key := keyFor(ip)
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.buckets == nil {
		p.buckets = map[netip.Prefix]*Bucket{}
	}
	// Periodically forget idle buckets so the map cannot grow without bound.
	if now.Sub(p.sweep) > time.Minute {
		for k, b := range p.buckets {
			if now.Sub(b.last) > 10*time.Minute {
				delete(p.buckets, k)
			}
		}
		p.sweep = now
	}
	b := p.buckets[key]
	if b == nil {
		b = &Bucket{}
		p.buckets[key] = b
	}
	return b.Allow(now, rate, burst)
}

func keyFor(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap()
	if ip.Is4() {
		return netip.PrefixFrom(ip, 32)
	}
	p, _ := ip.Prefix(64)
	return p
}
