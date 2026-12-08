package c2s

import (
	"crypto/sha1"
	"testing"
)

// The worked example in XEP-0474 (0.5.0), §6.
func TestSSDPHash(t *testing.T) {
	got := ssdpHash(sha1.New, []string{"SCRAM-SHA-1-PLUS", "SCRAM-SHA-1"}, []string{"tls-server-end-point", "tls-exporter"})
	if got != "G6k/rBLDqgOhRRaCuuatSDFkJ08=" {
		t.Fatalf("hash = %s", got)
	}
	if ssdpHash(sha1.New, []string{"SCRAM-SHA-1", "SCRAM-SHA-1-PLUS"}, nil) != "g00gt4Qd0gJ3EvnclTnY0KEYfRg=" {
		t.Fatal("without channel bindings")
	}
}
