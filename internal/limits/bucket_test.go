package limits

import (
	"net/netip"
	"testing"
	"time"
)

func TestBucket(t *testing.T) {
	var b Bucket
	now := time.Unix(1000, 0)
	for i := 0; i < 3; i++ {
		if !b.Allow(now, 1, 3) {
			t.Fatalf("burst token %d refused", i)
		}
	}
	if b.Allow(now, 1, 3) {
		t.Fatal("allowed beyond burst")
	}
	if !b.Allow(now.Add(time.Second), 1, 3) {
		t.Fatal("not refilled after 1s")
	}
	if b.Allow(now.Add(time.Second), 1, 3) {
		t.Fatal("refilled too much")
	}
}

func TestPerIPGroupsIPv6By64(t *testing.T) {
	var p PerIP
	a := netip.MustParseAddr("2001:db8:1:2::1")
	b := netip.MustParseAddr("2001:db8:1:2::ffff") // same /64
	c := netip.MustParseAddr("2001:db8:1:3::1")    // different /64
	if !p.Allow(a, 0.001, 1) {
		t.Fatal("first refused")
	}
	if p.Allow(b, 0.001, 1) {
		t.Fatal("same /64 not limited together")
	}
	if !p.Allow(c, 0.001, 1) {
		t.Fatal("different /64 limited")
	}
	v4 := netip.MustParseAddr("192.0.2.1")
	mapped := netip.MustParseAddr("::ffff:192.0.2.1")
	p.Allow(v4, 0.001, 1)
	if p.Allow(mapped, 0.001, 1) {
		t.Fatal("IPv4-mapped address escaped the IPv4 bucket")
	}
}
