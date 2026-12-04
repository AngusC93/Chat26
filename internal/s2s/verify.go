package s2s

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/idna"
)

var (
	oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidXmppAddr       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 8, 5} // RFC 6120 §13.7.1.4
	oidSRVName        = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 8, 7} // RFC 4985
)

// Verifier checks peer certificates for server-to-server streams.
//
// Trust: the system roots plus an optional extra CA file. Names (RFC 9525,
// RFC 6120 §13.7.2): DNS-ID, SRV-ID (_xmpp-server.domain or
// _xmpps-server.domain) or XmppAddr. Certificates with only the serverAuth
// extended key usage are accepted from connecting servers, because public CAs
// no longer issue clientAuth.
type Verifier struct {
	roots atomic.Pointer[x509.CertPool]
	now   func() time.Time

	mu        sync.Mutex
	extraPath string
}

// NewVerifier trusts the system roots and the CAs in extraRootsFile (if not empty).
func NewVerifier(extraRootsFile string) (*Verifier, error) {
	v := &Verifier{now: time.Now}
	if err := v.load(extraRootsFile); err != nil {
		return nil, err
	}
	return v, nil
}

// SetExtraRoots replaces the extra CA file if path differs from the current
// one, or force is set (to pick up a changed file). On error the current
// roots stay in place.
func (v *Verifier) SetExtraRoots(path string, force bool) error {
	v.mu.Lock()
	same := path == v.extraPath
	v.mu.Unlock()
	if same && !force {
		return nil
	}
	return v.load(path)
}

func (v *Verifier) load(path string) error {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if path != "" {
		pem, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("extra trusted CAs: %w", err)
		}
		if !pool.AppendCertsFromPEM(pem) {
			return fmt.Errorf("extra trusted CAs: %s contains no PEM certificates", path)
		}
	}
	v.mu.Lock()
	v.extraPath = path
	v.roots.Store(pool)
	v.mu.Unlock()
	return nil
}

// ErrNoCertificate is returned when the peer presented no certificate.
var ErrNoCertificate = errors.New("no certificate presented")

// Verify checks that chain (leaf first, as presented by the peer) is trusted
// and valid for domain.
func (v *Verifier) Verify(chain []*x509.Certificate, domain string) error {
	if len(chain) == 0 {
		return ErrNoCertificate
	}
	leaf := chain[0]
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         v.roots.Load(),
		Intermediates: inter,
		CurrentTime:   v.now(),
		// The usage check below is the one that matters; Any here stops
		// Go from demanding clientAuth for certificates of connecting servers.
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return err
	}
	if len(leaf.ExtKeyUsage) > 0 && !slices.ContainsFunc(leaf.ExtKeyUsage, func(u x509.ExtKeyUsage) bool {
		return u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageClientAuth || u == x509.ExtKeyUsageAny
	}) {
		return errors.New("certificate is not for TLS servers")
	}
	if !MatchesDomain(leaf, domain) {
		return fmt.Errorf("certificate is not valid for %s", domain)
	}
	return nil
}

// MatchesDomain reports whether leaf names domain as a DNS-ID (wildcards
// allowed in the leftmost label), an SRV-ID for XMPP server-to-server, or an
// XmppAddr.
func MatchesDomain(leaf *x509.Certificate, domain string) bool {
	ascii, err := idna.Lookup.ToASCII(domain)
	if err != nil {
		return false
	}
	if leaf.VerifyHostname(ascii) == nil {
		return true
	}
	for _, on := range otherNames(leaf) {
		switch {
		case on.oid.Equal(oidXmppAddr):
			if strings.EqualFold(on.value, domain) {
				return true
			}
		case on.oid.Equal(oidSRVName):
			for _, svc := range []string{"_xmpp-server.", "_xmpps-server."} {
				if n, ok := strings.CutPrefix(strings.ToLower(on.value), svc); ok {
					if a, err := idna.Lookup.ToASCII(n); err == nil && strings.EqualFold(a, ascii) {
						return true
					}
				}
			}
		}
	}
	return false
}

type otherName struct {
	oid   asn1.ObjectIdentifier
	value string
}

// otherNames extracts otherName entries of the subjectAltName extension,
// which the standard library does not parse.
//
//	GeneralName ::= CHOICE { otherName [0] IMPLICIT SEQUENCE { type-id OID, value [0] EXPLICIT ANY }, ... }
func otherNames(c *x509.Certificate) []otherName {
	var out []otherName
	for _, ext := range c.Extensions {
		if !ext.Id.Equal(oidSubjectAltName) {
			continue
		}
		var seq asn1.RawValue
		if rest, err := asn1.Unmarshal(ext.Value, &seq); err != nil || len(rest) > 0 || seq.Tag != asn1.TagSequence {
			return nil
		}
		data := seq.Bytes
		for len(data) > 0 {
			var gn asn1.RawValue
			var err error
			if data, err = asn1.Unmarshal(data, &gn); err != nil {
				return out
			}
			if gn.Class != asn1.ClassContextSpecific || gn.Tag != 0 || !gn.IsCompound {
				continue
			}
			var oid asn1.ObjectIdentifier
			rest, err := asn1.Unmarshal(gn.Bytes, &oid)
			if err != nil {
				continue
			}
			var explicit asn1.RawValue
			if _, err := asn1.Unmarshal(rest, &explicit); err != nil || explicit.Class != asn1.ClassContextSpecific || explicit.Tag != 0 {
				continue
			}
			var inner asn1.RawValue
			if _, err := asn1.Unmarshal(explicit.Bytes, &inner); err != nil || inner.Class != asn1.ClassUniversal {
				continue
			}
			switch inner.Tag {
			case asn1.TagUTF8String, asn1.TagIA5String:
				out = append(out, otherName{oid: oid, value: string(inner.Bytes)})
			}
		}
	}
	return out
}
