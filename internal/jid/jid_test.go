package jid

import (
	"errors"
	"testing"
)

func TestParseValid(t *testing.T) {
	cases := []struct {
		in, want, local, domain, resource string
	}{
		{"example.com", "example.com", "", "example.com", ""},
		{"EXAMPLE.com.", "example.com", "", "example.com", ""},
		{"juliet@example.com", "juliet@example.com", "juliet", "example.com", ""},
		{"Juliet@Example.COM/Balcony", "juliet@example.com/Balcony", "juliet", "example.com", "Balcony"},
		{"juliet@example.com/foo@bar/baz", "juliet@example.com/foo@bar/baz", "juliet", "example.com", "foo@bar/baz"},
		{"example.com/foo@bar", "example.com/foo@bar", "", "example.com", "foo@bar"},
		{"juliet@example.com/ space ok", "juliet@example.com/ space ok", "juliet", "example.com", " space ok"},
		{"ΣΑΜ@example.com", "σαμ@example.com", "σαμ", "example.com", ""},
		{"user@bücher.example", "user@bücher.example", "user", "bücher.example", ""},
		{"user@xn--bcher-kva.example", "user@bücher.example", "user", "bücher.example", ""},
		{"user@[::1]", "user@[::1]", "user", "[::1]", ""},
		{"user@192.0.2.1/r", "user@192.0.2.1/r", "user", "192.0.2.1", "r"},
		{"juliet@example.com/♚", "juliet@example.com/♚", "juliet", "example.com", "♚"},
	}
	for _, c := range cases {
		j, err := Parse(c.in)
		if err != nil {
			t.Errorf("Parse(%q): %v", c.in, err)
			continue
		}
		if j.String() != c.want || j.Local() != c.local || j.Domain() != c.domain || j.Resource() != c.resource {
			t.Errorf("Parse(%q) = %q [%q|%q|%q], want %q [%q|%q|%q]",
				c.in, j, j.Local(), j.Domain(), j.Resource(), c.want, c.local, c.domain, c.resource)
		}
		// Canonical form must be a fixed point.
		k, err := Parse(j.String())
		if err != nil || !k.Equal(j) {
			t.Errorf("reparse of %q = %q, %v", j, k, err)
		}
	}
}

func TestParseInvalid(t *testing.T) {
	cases := []struct {
		in  string
		err error
	}{
		{"", ErrEmpty},
		{"@example.com", ErrEmptyLocal},
		{"juliet@", ErrEmptyDomain},
		{"juliet@example.com/", ErrEmptyResource},
		{"jul\"iet@example.com", ErrInvalidLocal},
		{"jul<iet@example.com", ErrInvalidLocal},
		{"jul iet@example.com", ErrInvalidLocal},
		{"juliet@exa mple.com", ErrInvalidDomain},
		{"juliet@-bad.com", ErrInvalidDomain},
		{"juliet@a..b", ErrInvalidDomain},
		{"juliet@[1.2.3.4]", ErrInvalidDomain},
		{"juliet@example.com/\x00", ErrInvalidResource},
		{string(make([]byte, 1024)) + "@x", ErrTooLong},
	}
	for _, c := range cases {
		if _, err := Parse(c.in); !errors.Is(err, c.err) {
			t.Errorf("Parse(%q) err = %v, want %v", trunc(c.in), err, c.err)
		}
	}
}

func TestAccessorsNoAlloc(t *testing.T) {
	j := MustParse("romeo@example.net/orchard")
	allocs := testing.AllocsPerRun(100, func() {
		b := j.Bare()
		_ = b.String()
		_ = j.DomainJID()
		_ = j.Local()
		_ = j.Resource()
	})
	if allocs != 0 {
		t.Fatalf("accessors allocate: %v", allocs)
	}
	if j.Bare().String() != "romeo@example.net" || !j.Bare().IsBare() {
		t.Fatalf("Bare = %q", j.Bare())
	}
	if d := j.DomainJID(); d.String() != "example.net" || !d.IsDomain() {
		t.Fatalf("DomainJID = %q", d)
	}
	r, err := j.Bare().WithResource("garden")
	if err != nil || r.String() != "romeo@example.net/garden" {
		t.Fatalf("WithResource = %q, %v", r, err)
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"a@b/c", "Σ@bücher.example/♚", "x@[::1]", "a@b.", "@", "/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		j, err := Parse(s)
		if err != nil {
			return
		}
		k, err := Parse(j.String())
		if err != nil {
			t.Fatalf("canonical %q of %q does not reparse: %v", j, s, err)
		}
		if !k.Equal(j) {
			t.Fatalf("not idempotent: %q -> %q -> %q", s, j, k)
		}
	})
}

func BenchmarkParseASCII(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = Parse("juliet@capulet.example/balcony")
	}
}

func trunc(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

func TestValidLDH(t *testing.T) {
	for s, want := range map[string]bool{
		"a": true, "a.b": true, "a-b.c": true, "a.": false, ".a": false, "a..b": false,
		"-a": false, "a-": false, "A": false, "": false,
	} {
		if got := validLDH(s); got != want {
			t.Errorf("validLDH(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestParseCanonicalNoAlloc(t *testing.T) {
	in := "juliet@capulet.example/balcony"
	if a := testing.AllocsPerRun(100, func() { _, _ = Parse(in) }); a != 0 {
		t.Fatalf("canonical parse allocates %v", a)
	}
}
