package limits

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Ban kinds.
const (
	BanIP      = "ip"      // Target is an address or CIDR prefix
	BanAccount = "account" // Target is a local bare JID
)

// Ban refuses connections from an address range, or logins to an account.
type Ban struct {
	ID      int64      `json:"id"`
	Kind    string     `json:"kind"`
	Target  string     `json:"target"`
	Reason  string     `json:"reason"`
	By      string     `json:"by"`
	Created time.Time  `json:"created"`
	Expires *time.Time `json:"expires,omitempty"`
}

// Active reports whether b applies at t.
func (b Ban) Active(t time.Time) bool { return b.Expires == nil || t.Before(*b.Expires) }

// BanStore persists bans.
type BanStore interface {
	List(ctx context.Context) ([]Ban, error)
	Add(ctx context.Context, b Ban) (Ban, error)
	Delete(ctx context.Context, id int64) (bool, error)
}

// Bans is the ban list, checked on the connection and login paths with one
// atomic load.
type Bans struct {
	Store BanStore
	mu    sync.Mutex // serialises writers
	cur   atomic.Pointer[[]Ban]
}

// NormalizeTarget validates a ban target, returning its canonical form.
func NormalizeTarget(kind, target string) (string, error) {
	target = strings.TrimSpace(target)
	switch kind {
	case BanIP:
		if p, err := netip.ParsePrefix(target); err == nil {
			return p.Masked().String(), nil
		}
		if a, err := netip.ParseAddr(target); err == nil {
			return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()).String(), nil
		}
		return "", errors.New("target must be an IP address or CIDR prefix")
	case BanAccount:
		if !strings.Contains(target, "@") || strings.Contains(target, "/") {
			return "", errors.New("target must be a bare JID such as user@example.com")
		}
		return strings.ToLower(target), nil
	}
	return "", errors.New("kind must be ip or account")
}

// Load reads the bans from the store.
func (b *Bans) Load(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.reload(ctx)
}

func (b *Bans) reload(ctx context.Context) error {
	list, err := b.Store.List(ctx)
	if err != nil {
		return err
	}
	b.cur.Store(&list)
	return nil
}

// List returns every ban, expired ones included.
func (b *Bans) List() []Ban {
	if p := b.cur.Load(); p != nil {
		return slices.Clone(*p)
	}
	return nil
}

// Add stores a ban.
func (b *Bans) Add(ctx context.Context, ban Ban) (Ban, error) {
	t, err := NormalizeTarget(ban.Kind, ban.Target)
	if err != nil {
		return Ban{}, err
	}
	ban.Target = t
	b.mu.Lock()
	defer b.mu.Unlock()
	saved, err := b.Store.Add(ctx, ban)
	if err != nil {
		return Ban{}, err
	}
	return saved, b.reload(ctx)
}

// Remove deletes a ban; it reports whether it existed.
func (b *Bans) Remove(ctx context.Context, id int64) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	ok, err := b.Store.Delete(ctx, id)
	if err != nil {
		return false, err
	}
	return ok, b.reload(ctx)
}

// IP returns the ban covering ip, if any.
func (b *Bans) IP(ip netip.Addr) *Ban {
	p := b.cur.Load()
	if p == nil {
		return nil
	}
	ip = ip.Unmap()
	now := time.Now()
	for i := range *p {
		ban := &(*p)[i]
		if ban.Kind != BanIP || !ban.Active(now) {
			continue
		}
		if pre, err := netip.ParsePrefix(ban.Target); err == nil && pre.Contains(ip) {
			return ban
		}
	}
	return nil
}

// Account returns the ban on a bare JID, if any.
func (b *Bans) Account(bare string) *Ban {
	p := b.cur.Load()
	if p == nil {
		return nil
	}
	now := time.Now()
	for i := range *p {
		if ban := &(*p)[i]; ban.Kind == BanAccount && ban.Target == bare && ban.Active(now) {
			return ban
		}
	}
	return nil
}

// MemoryBans is an in-memory BanStore.
type MemoryBans struct {
	mu   sync.Mutex
	next int64
	l    []Ban
}

func (m *MemoryBans) List(context.Context) ([]Ban, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.l), nil
}

func (m *MemoryBans) Add(_ context.Context, b Ban) (Ban, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.next++
	b.ID = m.next
	if b.Created.IsZero() {
		b.Created = time.Now()
	}
	m.l = append(m.l, b)
	return b, nil
}

func (m *MemoryBans) Delete(_ context.Context, id int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := len(m.l)
	m.l = slices.DeleteFunc(m.l, func(b Ban) bool { return b.ID == id })
	return len(m.l) != n, nil
}
