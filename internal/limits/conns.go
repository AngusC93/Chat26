package limits

import (
	"net/netip"
	"sync"
)

// Conns counts open connections per address (IPv6 per /64, as for PerIP).
type Conns struct {
	mu sync.Mutex
	m  map[netip.Prefix]int
}

// Acquire takes a slot for ip if fewer than max are open.
func (c *Conns) Acquire(ip netip.Addr, max int) bool {
	k := keyFor(ip)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[netip.Prefix]int{}
	}
	if max > 0 && c.m[k] >= max {
		return false
	}
	c.m[k]++
	return true
}

// Release gives back a slot taken by Acquire.
func (c *Conns) Release(ip netip.Addr) {
	k := keyFor(ip)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m[k] <= 1 {
		delete(c.m, k)
	} else {
		c.m[k]--
	}
}
