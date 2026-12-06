package c2s

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"xmppd/internal/certs"

	"github.com/coreos/go-oidc/v3/oidc"

	"xmppd/internal/chat"
	"xmppd/internal/config"
	"xmppd/internal/jid"
)

// SASL OAUTHBEARER (RFC 7628) for single sign-on in the web client.
//
// The client signs in at the OIDC provider in chat_client.sso and
// sends the token it got (an ID token, or a JWT access token whose audience
// is accepted). The token must be signed by that provider, unexpired, for an
// accepted audience, and name a directory account in the username claim.
//
// Discovery follows XEP-0493 and RFC 7628 §3.2.2: a client that sends no
// usable token is answered with a JSON challenge naming the provider's
// openid-configuration and the scopes to ask for, then fails once it
// acknowledges with a single 0x01.

const (
	mechOAuthBearer = "OAUTHBEARER"
	// oidcRetry is how long a provider that could not be reached is left
	// alone before discovery is tried again.
	oidcRetry = 30 * time.Second
)

// oauthMech is one OAUTHBEARER exchange.
type oauthMech struct {
	ss      *session
	user    string
	errSent bool // the error challenge was sent; only 0x01 may follow
}

func (m *oauthMech) local() string { return m.user }

func (m *oauthMech) next(in []byte) ([]byte, bool, error) {
	if m.errSent {
		if !bytes.Equal(in, []byte{1}) {
			return nil, false, failed("malformed-request", "")
		}
		return nil, false, failed("not-authorized", "")
	}
	if in == nil {
		return []byte{}, false, nil // ask for the initial response
	}
	authzid, token, ok := parseOAuthBearer(in)
	if !ok {
		return nil, false, failed("malformed-request", "")
	}
	m.ss.authTried = authzid // may be empty: the token names the user
	local, err := m.ss.srv.verifyLoginToken(m.ss.domain, token)
	if err != nil {
		m.ss.log.Info("oauthbearer sign-in refused", "err", err)
		m.ss.srv.Metrics.Failures.Inc()
		m.errSent = true
		return m.ss.srv.oauthErrorChallenge(), false, nil
	}
	if err := m.ss.checkAuthzid(authzid, local); err != nil {
		return nil, false, err
	}
	m.user = local
	return nil, true, nil
}

// parseOAuthBearer reads an RFC 7628 client response:
// gs2-header 0x01 *(key=value 0x01) 0x01, with auth=Bearer <token>.
func parseOAuthBearer(in []byte) (authzid, token string, ok bool) {
	s := string(in)
	// gs2-header: "n,", "y," or "p=…," then [a=authzid] ","
	parts := strings.SplitN(s, ",", 3)
	if len(parts) != 3 || (parts[0] != "n" && parts[0] != "y") {
		return "", "", false
	}
	if a := parts[1]; a != "" {
		if !strings.HasPrefix(a, "a=") {
			return "", "", false
		}
		authzid = scramUnescape(a[2:])
	}
	rest := parts[2]
	if !strings.HasPrefix(rest, "\x01") || !strings.HasSuffix(rest, "\x01\x01") {
		return "", "", false
	}
	for _, kv := range strings.Split(strings.TrimSuffix(rest[1:], "\x01\x01"), "\x01") {
		k, v, found := strings.Cut(kv, "=")
		if !found {
			return "", "", false
		}
		if k == "auth" {
			scheme, t, found := strings.Cut(v, " ")
			if !found || !strings.EqualFold(scheme, "Bearer") {
				return "", "", false
			}
			token = strings.TrimSpace(t)
		}
	}
	return authzid, token, true
}

// oauthErrorChallenge is RFC 7628's error message, which XEP-0493 clients
// use to find the provider's discovery document.
func (srv *Server) oauthErrorChallenge() []byte {
	msg := map[string]string{"status": "invalid_token"}
	if sso := srv.Config.Load().ChatClient.SSO; sso.Configured() {
		msg["openid-configuration"] = strings.TrimSuffix(sso.Issuer, "/") + "/.well-known/openid-configuration"
		msg["scope"] = strings.Join(chat.Scopes(sso), " ")
	}
	b, _ := json.Marshal(msg)
	return b
}

// verifyLoginToken checks a token from the single sign-on provider and
// returns the directory localpart it names.
func (srv *Server) verifyLoginToken(domain, token string) (string, error) {
	if token == "" {
		return "", errors.New("no token")
	}
	m := srv.Config.Load().ChatClient.SSO
	if !m.Configured() {
		return "", errors.New("single sign-on is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	v, err := srv.oidc.verifier(m)
	if err != nil {
		return "", err
	}
	tok, err := v.Verify(ctx, token)
	if err != nil {
		return "", err
	}
	accepted := m.Audiences
	if len(accepted) == 0 {
		accepted = []string{m.ClientID}
	}
	if !slices.ContainsFunc(tok.Audience, func(a string) bool { return slices.Contains(accepted, a) }) {
		return "", fmt.Errorf("audience %v not accepted", tok.Audience)
	}
	var claims map[string]any
	if err := tok.Claims(&claims); err != nil {
		return "", err
	}
	if err := config.CheckAuthStrength(claims, m.RequiredACR, m.RequiredAMR); err != nil {
		return "", err
	}
	claim := m.UsernameClaim
	if claim == "" {
		claim = "preferred_username"
	}
	name, _ := claims[claim].(string)
	if at := strings.LastIndexByte(name, '@'); at >= 0 {
		if name[at+1:] != domain {
			return "", fmt.Errorf("%s %q is for another domain", claim, name)
		}
		name = name[:at]
	}
	local, err := jid.NormalizeLocal(name)
	if err != nil || local == "" {
		return "", fmt.Errorf("%s %q is not a username", claim, name)
	}
	bare, err := jid.New(local, domain, "")
	if err != nil || !srv.accountExists(bare) {
		return "", fmt.Errorf("no account %s@%s in the directory", local, domain)
	}
	return local, nil
}

// oidcVerifiers keeps one verifier per provider, discovered on first use,
// so the server starts while a provider is down.
type oidcVerifiers struct {
	mu sync.Mutex
	m  map[string]*oidcEntry
}

type oidcEntry struct {
	v      *oidc.IDTokenVerifier
	err    error
	failed time.Time
}

func (o *oidcVerifiers) verifier(m config.SSOConfig) (*oidc.IDTokenVerifier, error) {
	key := m.Issuer + "\x00" + m.CAFile
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.m == nil {
		o.m = map[string]*oidcEntry{}
	}
	if e := o.m[key]; e != nil && (e.v != nil || time.Since(e.failed) < oidcRetry) {
		return e.v, e.err
	}
	v, err := discover(m)
	e := &oidcEntry{v: v, err: err}
	if err != nil {
		e.failed = time.Now()
	}
	o.m[key] = e
	return v, err
}

// discover fetches the provider's metadata. The verifier keeps the HTTP
// client to refresh the provider's keys, so it is not tied to one request.
func discover(m config.SSOConfig) (*oidc.IDTokenVerifier, error) {
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	if m.CAFile != "" {
		pem, err := os.ReadFile(m.CAFile)
		if err != nil {
			return nil, fmt.Errorf("ca_file: %w", err)
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ca_file: no certificates in %s", m.CAFile)
		}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, CurvePreferences: certs.CurvePreferences}
	ctx := oidc.ClientContext(context.Background(), &http.Client{Transport: tr, Timeout: 10 * time.Second})
	p, err := oidc.NewProvider(ctx, m.Issuer)
	if err != nil {
		return nil, fmt.Errorf("discovering %s: %w", m.Issuer, err)
	}
	// Audiences are checked against the method's list afterwards.
	return p.Verifier(&oidc.Config{SkipClientIDCheck: true}), nil
}
