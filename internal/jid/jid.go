// Package jid implements XMPP addresses as defined in RFC 7622.
//
// A JID is stored as its canonical string plus offsets, so taking the bare
// JID, the domain or the string form never allocates. Parsing has a fast path
// for the common all-ASCII case that skips the PRECIS and IDNA machinery,
// because JIDs are parsed on the stanza routing hot path.
package jid

import (
	"errors"
	"net/netip"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/text/secure/precis"
)

// MaxPartLen is the maximum length in bytes of each part (RFC 7622 §3.2-3.4).
const MaxPartLen = 1023

var (
	ErrEmpty           = errors.New("jid: empty")
	ErrEmptyLocal      = errors.New("jid: empty localpart")
	ErrEmptyDomain     = errors.New("jid: empty domainpart")
	ErrEmptyResource   = errors.New("jid: empty resourcepart")
	ErrTooLong         = errors.New("jid: part exceeds 1023 bytes")
	ErrInvalidLocal    = errors.New("jid: invalid localpart")
	ErrInvalidDomain   = errors.New("jid: invalid domainpart")
	ErrInvalidResource = errors.New("jid: invalid resourcepart")
)

// JID is an immutable, normalised XMPP address. The zero value is the empty JID.
type JID struct {
	s     string // canonical form: [local@]domain[/resource]
	at    int    // index of '@' in s, or -1 if there is no localpart
	slash int    // index of '/' in s, or len(s) if there is no resource
}

// Parse parses and normalises s per RFC 7622 §3.2: the resourcepart is split
// off at the first '/', then the localpart at the first '@' before it.
func Parse(s string) (JID, error) {
	if s == "" {
		return JID{}, ErrEmpty
	}
	var local, domain, resource string
	hasRes := false
	rest := s
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		resource, rest, hasRes = rest[i+1:], rest[:i], true
		if resource == "" {
			return JID{}, ErrEmptyResource
		}
	}
	hasLocal := false
	if i := strings.IndexByte(rest, '@'); i >= 0 {
		local, domain, hasLocal = rest[:i], rest[i+1:], true
		if local == "" {
			return JID{}, ErrEmptyLocal
		}
	} else {
		domain = rest
	}

	var err error
	if hasLocal {
		if local, err = normLocal(local); err != nil {
			return JID{}, err
		}
	}
	if domain, err = normDomain(domain); err != nil {
		return JID{}, err
	}
	if hasRes {
		if resource, err = normResource(resource); err != nil {
			return JID{}, err
		}
	}
	// Fast path: if normalisation changed nothing, reuse the input string.
	n := len(domain)
	if hasLocal {
		n += len(local) + 1
	}
	if hasRes {
		n += len(resource) + 1
	}
	if n == len(s) {
		j := JID{s: s, at: -1}
		if hasLocal {
			j.at = len(local)
		}
		j.slash = j.at + 1 + len(domain)
		if j.Local() == local && j.Domain() == domain && j.Resource() == resource &&
			(!hasLocal || s[j.at] == '@') && (!hasRes || s[j.slash] == '/') {
			return j, nil
		}
	}
	return build(local, domain, resource, hasLocal, hasRes), nil
}

// MustParse is Parse that panics on error; for tests and constants only.
func MustParse(s string) JID {
	j, err := Parse(s)
	if err != nil {
		panic(err)
	}
	return j
}

// New builds a JID from parts, normalising each. Empty local/resource mean absent.
func New(local, domain, resource string) (JID, error) {
	var err error
	if local != "" {
		if local, err = normLocal(local); err != nil {
			return JID{}, err
		}
	}
	if domain, err = normDomain(domain); err != nil {
		return JID{}, err
	}
	if resource != "" {
		if resource, err = normResource(resource); err != nil {
			return JID{}, err
		}
	}
	return build(local, domain, resource, local != "", resource != ""), nil
}

func build(local, domain, resource string, hasLocal, hasRes bool) JID {
	n := len(domain)
	if hasLocal {
		n += len(local) + 1
	}
	if hasRes {
		n += len(resource) + 1
	}
	var b strings.Builder
	b.Grow(n)
	j := JID{at: -1}
	if hasLocal {
		b.WriteString(local)
		j.at = b.Len()
		b.WriteByte('@')
	}
	b.WriteString(domain)
	j.slash = b.Len()
	if hasRes {
		b.WriteByte('/')
		b.WriteString(resource)
	}
	j.s = b.String()
	return j
}

// String returns the canonical form.
func (j JID) String() string { return j.s }

// IsZero reports whether j is the empty JID.
func (j JID) IsZero() bool { return j.s == "" }

// Local returns the localpart, or "".
func (j JID) Local() string {
	if j.at < 0 {
		return ""
	}
	return j.s[:j.at]
}

// Domain returns the domainpart.
func (j JID) Domain() string {
	if j.s == "" {
		return ""
	}
	return j.s[j.at+1 : j.slash]
}

// Resource returns the resourcepart, or "".
func (j JID) Resource() string {
	if j.slash >= len(j.s) {
		return ""
	}
	return j.s[j.slash+1:]
}

// IsBare reports whether j has no resourcepart.
func (j JID) IsBare() bool { return j.slash >= len(j.s) }

// IsDomain reports whether j is a bare domain (no localpart, no resource).
func (j JID) IsDomain() bool { return j.at < 0 && j.IsBare() && j.s != "" }

// Bare returns j without its resourcepart. It does not allocate.
func (j JID) Bare() JID {
	if j.IsBare() {
		return j
	}
	return JID{s: j.s[:j.slash], at: j.at, slash: j.slash}
}

// DomainJID returns the bare domain JID. It does not allocate.
func (j JID) DomainJID() JID {
	d := j.s[j.at+1 : j.slash]
	return JID{s: d, at: -1, slash: len(d)}
}

// WithResource returns the full JID bare(j)/resource, normalising resource.
func (j JID) WithResource(resource string) (JID, error) {
	r, err := normResource(resource)
	if err != nil {
		return JID{}, err
	}
	return build(j.Local(), j.Domain(), r, j.at >= 0, true), nil
}

// Equal reports whether a and b are the same address.
func (j JID) Equal(o JID) bool { return j.s == o.s }

// --- normalisation ---

var (
	localProfile    = precis.UsernameCaseMapped
	resourceProfile = precis.OpaqueString
	idnaProfile     = idna.New(idna.MapForLookup(), idna.StrictDomainName(false), idna.Transitional(false))
)

// RFC 7622 §3.3.1: characters disallowed in localparts in addition to PRECIS.
const localForbidden = "\"&'/:<>@"

func normLocal(s string) (string, error) {
	if len(s) > MaxPartLen {
		return "", ErrTooLong
	}
	if out, ok := asciiLocal(s); ok {
		return out, nil
	}
	out, err := localProfile.String(s)
	if err != nil || out == "" {
		return "", ErrInvalidLocal
	}
	if strings.ContainsAny(out, localForbidden) {
		return "", ErrInvalidLocal
	}
	if len(out) > MaxPartLen {
		return "", ErrTooLong
	}
	return out, nil
}

// asciiLocal handles the printable-ASCII case: UsernameCaseMapped then reduces
// to lowercasing. ok=false means "use the full PRECIS path"; for ASCII input
// that also covers rejection, so error messages stay in one place.
func asciiLocal(s string) (string, bool) {
	upper := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7e || strings.IndexByte(localForbidden, c) >= 0 {
			return "", false
		}
		if 'A' <= c && c <= 'Z' {
			upper = true
		}
	}
	if !upper {
		return s, true
	}
	return strings.ToLower(s), true
}

func normResource(s string) (string, error) {
	if s == "" {
		return "", ErrEmptyResource
	}
	if len(s) > MaxPartLen {
		return "", ErrTooLong
	}
	ascii := true
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c > 0x7e {
			ascii = false
			break
		}
	}
	if ascii {
		return s, nil // OpaqueString is the identity on printable ASCII
	}
	out, err := resourceProfile.String(s)
	if err != nil || out == "" {
		return "", ErrInvalidResource
	}
	if len(out) > MaxPartLen {
		return "", ErrTooLong
	}
	return out, nil
}

func normDomain(s string) (string, error) {
	s = strings.TrimSuffix(s, ".") // RFC 7622 §3.2: strip one trailing dot
	if s == "" {
		return "", ErrEmptyDomain
	}
	if len(s) > MaxPartLen {
		return "", ErrTooLong
	}
	// IP literals: [IPv6] or dotted IPv4.
	if s[0] == '[' {
		if s[len(s)-1] != ']' {
			return "", ErrInvalidDomain
		}
		a, err := netip.ParseAddr(s[1 : len(s)-1])
		if err != nil || !a.Is6() {
			return "", ErrInvalidDomain
		}
		return "[" + a.String() + "]", nil
	}
	if digitsAndDots(s) {
		if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
			return a.String(), nil
		}
	}
	if out, ok := asciiDomain(s); ok {
		return out, nil
	}
	// Full IDNA2008 path: validate via ToASCII, store the Unicode form (RFC 7622 §3.2.2).
	a, err := idnaProfile.ToASCII(s)
	if err != nil {
		return "", ErrInvalidDomain
	}
	if !validLDH(a) {
		return "", ErrInvalidDomain
	}
	u, err := idnaProfile.ToUnicode(a)
	if err != nil || u == "" {
		return "", ErrInvalidDomain
	}
	if len(u) > MaxPartLen {
		return "", ErrTooLong
	}
	return u, nil
}

// asciiDomain fast-paths LDH domains that contain no punycode labels.
func asciiDomain(s string) (string, bool) {
	upper := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '.':
		case 'A' <= c && c <= 'Z':
			upper = true
		default:
			return "", false
		}
	}
	if upper {
		s = strings.ToLower(s)
	}
	if strings.Contains(s, "xn--") || !validLDH(s) {
		return "", false // let IDNA validate / reject
	}
	return s, true
}

// validLDH checks label lengths and hyphen placement on an ASCII domain.
func validLDH(s string) bool {
	if len(s) > 253 {
		return false
	}
	start := 0
	for i := 0; i <= len(s); i++ {
		if i < len(s) && s[i] != '.' {
			c := s[i]
			if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-') {
				return false
			}
			continue
		}
		label := s[start:i]
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		start = i + 1
	}
	return true
}

// digitsAndDots guards the IPv4 check, because netip.ParseAddr allocates
// an error value for every ordinary domain name.
func digitsAndDots(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c != '.' && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// NormalizeLocal normalises a localpart (RFC 7622 §3.3), e.g. a SASL
// username, without building a JID.
func NormalizeLocal(s string) (string, error) {
	if s == "" {
		return "", ErrEmptyLocal
	}
	return normLocal(s)
}

// NormalizeResource normalises a resourcepart (RFC 7622 §3.4).
func NormalizeResource(s string) (string, error) { return normResource(s) }
