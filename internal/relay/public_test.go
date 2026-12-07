package relay

import (
	"net/netip"
	"testing"
)

func TestPublic(t *testing.T) {
	for s, want := range map[string]bool{
		"93.184.216.34":      true,
		"2606:4700::1111":    true,
		"127.0.0.1":          false,
		"10.1.2.3":           false,
		"100.64.0.1":         false,
		"169.254.169.254":    false,
		"::1":                false,
		"fd00::1":            false,
		"fe80::1":            false,
		"64:ff9b::a9fe:a9fe": false,
		"64:ff9b:1::1":       false,
		"2002:7f00:1::":      false,
		"2001:0:4136::1":     false,
	} {
		if got := public(netip.MustParseAddr(s)); got != want {
			t.Errorf("public(%s) = %v, want %v", s, got, want)
		}
	}
}
