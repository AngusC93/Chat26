package limits

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestBans(t *testing.T) {
	b := &Bans{Store: &MemoryBans{}}
	ctx := context.Background()
	past := time.Now().Add(-time.Minute)
	for _, x := range []Ban{
		{Kind: BanIP, Target: "192.0.2.0/24"},
		{Kind: BanIP, Target: "2001:db8::1"},
		{Kind: BanAccount, Target: "Spammer@example.com"},
		{Kind: BanIP, Target: "198.51.100.7", Expires: &past},
	} {
		if _, err := b.Add(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		ip     string
		banned bool
	}{{"192.0.2.55", true}, {"::ffff:192.0.2.1", true}, {"192.0.3.1", false}, {"2001:db8::1", true}, {"2001:db8::2", false}, {"198.51.100.7", false}} {
		if got := b.IP(netip.MustParseAddr(c.ip)) != nil; got != c.banned {
			t.Errorf("%s banned=%v", c.ip, got)
		}
	}
	if b.Account("spammer@example.com") == nil || b.Account("alice@example.com") != nil {
		t.Error("account bans")
	}
	if _, err := b.Add(ctx, Ban{Kind: BanIP, Target: "nonsense"}); err == nil {
		t.Error("invalid target accepted")
	}
	id := b.List()[0].ID
	if ok, _ := b.Remove(ctx, id); !ok || b.IP(netip.MustParseAddr("192.0.2.55")) != nil {
		t.Error("remove")
	}
}

func TestConns(t *testing.T) {
	var c Conns
	ip := netip.MustParseAddr("2001:db8::1")
	if !c.Acquire(ip, 2) || !c.Acquire(netip.MustParseAddr("2001:db8::2"), 2) {
		t.Fatal("acquire")
	}
	if c.Acquire(ip, 2) {
		t.Fatal("third connection from the same /64 allowed")
	}
	c.Release(ip)
	if !c.Acquire(ip, 2) {
		t.Fatal("slot not released")
	}
}
