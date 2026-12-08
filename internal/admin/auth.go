package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"xmppd/internal/certs"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"xmppd/internal/config"
	"xmppd/internal/storage"
)

// Role is an admin permission level. Each role includes those below it.
type Role int

const (
	RoleNone Role = iota
	RoleViewer
	RoleOperator
	RoleAdmin
)

func (r Role) String() string {
	return [...]string{"none", "viewer", "operator", "admin"}[r]
}

func parseRole(s string) Role {
	switch s {
	case "viewer":
		return RoleViewer
	case "operator":
		return RoleOperator
	case "admin":
		return RoleAdmin
	}
	return RoleNone
}

// Principal is an authenticated caller.
type Principal struct {
	Subject string
	Name    string
	Email   string
	Role    Role
	IP      netip.Addr
	// Bearer is true for API clients with an OIDC access token; false for the
	// browser UI with a session cookie.
	Bearer bool
	token  string    // session token, so long-lived streams can re-check it
	expiry time.Time // bearer token expiry, which ends long-lived streams
}

func (p *Principal) actor() storage.Actor {
	return storage.Actor{Subject: p.Subject, Name: p.Name, IP: p.IP}
}

const (
	sessionCookie = "__Host-xmppd_admin"
	loginCookie   = "__Host-xmppd_login"
	// csrfHeader must be present on every state-changing request made with a
	// session cookie. Browsers do not let other sites set custom headers
	// without a CORS preflight, which this server never approves.
	csrfHeader = "X-Requested-With"
	csrfValue  = "xmppd-admin"
	// backgroundHeader marks a request the console made on its own (a timed
	// refresh), not because the admin did something: it does not keep the
	// session from going idle. The live stats stream is always background.
	backgroundHeader = "X-Xmppd-Background"
	statsStreamPath  = "/api/v1/stats/stream"

	sessionTTL = 8 * time.Hour // absolute lifetime
	// sessionIdle ends a session after this long without the admin doing
	// anything (ISM-0428: at most 15 minutes). Background requests do not
	// count: see backgroundHeader.
	sessionIdle = 15 * time.Minute
	loginTTL    = 10 * time.Minute
	maxPending  = 10000
)

// oidcAuth implements sign-in with authorization code + PKCE, handled by the
// server (backend for frontend): the browser never sees a token, only an
// opaque random session id in an HttpOnly cookie.
type oidcAuth struct {
	cfg          config.OIDCBootstrap
	roles        config.RoleMapBootstrap
	clientSecret string
	client       *http.Client
	baseCtx      context.Context // outlives requests: go-oidc fetches keys with it

	mu       sync.Mutex
	provider *oidc.Provider
	pending  map[string]pendingLogin
}

type pendingLogin struct {
	nonce, verifier, returnTo string
	expires                   time.Time
}

func newOIDCAuth(ctx context.Context, b *config.Bootstrap) (*oidcAuth, error) {
	o := &oidcAuth{cfg: b.Admin.OIDC, roles: b.Admin.Roles, pending: map[string]pendingLogin{}}
	if o.cfg.Issuer == "" {
		return nil, nil
	}
	if f := o.cfg.ClientSecretFile; f != "" {
		sec, err := config.ReadSecretFile(f)
		if err != nil {
			return nil, fmt.Errorf("admin.oidc.client_secret_file: %w", err)
		}
		o.clientSecret = sec
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	if f := o.cfg.CAFile; f != "" {
		pem, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("admin.oidc.ca_file: %w", err)
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("admin.oidc.ca_file: no certificates in %s", f)
		}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, CurvePreferences: certs.CurvePreferences}
	o.client = &http.Client{Transport: tr, Timeout: 10 * time.Second}
	o.baseCtx = oidc.ClientContext(ctx, o.client)
	return o, nil
}

// getProvider discovers the issuer on first use and retries on later calls
// if it failed, so the server starts even while the IdP is down.
func (o *oidcAuth) getProvider() (*oidc.Provider, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.provider != nil {
		return o.provider, nil
	}
	p, err := oidc.NewProvider(o.baseCtx, o.cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("identity provider unavailable: %w", err)
	}
	o.provider = p
	return p, nil
}

func (o *oidcAuth) oauth2(p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID: o.cfg.ClientID, ClientSecret: o.clientSecret, RedirectURL: o.cfg.RedirectURL,
		Endpoint: p.Endpoint(), Scopes: o.cfg.Scopes,
	}
}

// roleFrom maps the role claim (a string or list of strings, found at a
// dotted path) to the highest role it grants.
func (o *oidcAuth) roleFrom(claims map[string]any) Role {
	var v any = claims
	for part := range strings.SplitSeq(o.cfg.RoleClaim, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return RoleNone
		}
		v = m[part]
	}
	var vals []string
	switch x := v.(type) {
	case string:
		vals = []string{x}
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok {
				vals = append(vals, s)
			}
		}
	}
	best := RoleNone
	for _, val := range vals {
		switch {
		case slices.Contains(o.roles.Admin, val):
			best = max(best, RoleAdmin)
		case slices.Contains(o.roles.Operator, val):
			best = max(best, RoleOperator)
		case slices.Contains(o.roles.Viewer, val):
			best = max(best, RoleViewer)
		}
	}
	return best
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// safeReturn accepts only local paths, so the login flow cannot be used as an
// open redirect.
func safeReturn(p string) string {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n") ||
		strings.HasPrefix(p, "/auth/") {
		return "/"
	}
	return p
}

// handleLogin starts sign-in: GET /auth/login?return=/path
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	o := s.oidc
	if o == nil {
		s.authPage(w, http.StatusServiceUnavailable, "Sign-in is not configured",
			"Set [admin.oidc] in the bootstrap file. Until then, use the command line.")
		return
	}
	// The sign-in banner (ISM-0408), acknowledged before the provider.
	if b := s.Config.Load().Web.SignInBanner; b != "" && r.URL.Query().Get("ack") != "1" {
		s.bannerPage(w, b, safeReturn(r.URL.Query().Get("return")))
		return
	}
	p, err := o.getProvider()
	if err != nil {
		s.log.Warn("admin sign-in: discovery failed", "err", err)
		s.authPage(w, http.StatusBadGateway, "Sign-in is unavailable", "The identity provider could not be reached. Try again shortly.")
		return
	}
	state, nonce, verifier := randomToken(), randomToken(), oauth2.GenerateVerifier()
	now := time.Now()
	o.mu.Lock()
	for k, v := range o.pending {
		if now.After(v.expires) {
			delete(o.pending, k)
		}
	}
	full := len(o.pending) >= maxPending
	if !full {
		o.pending[state] = pendingLogin{nonce: nonce, verifier: verifier,
			returnTo: safeReturn(r.URL.Query().Get("return")), expires: now.Add(loginTTL)}
	}
	o.mu.Unlock()
	if full {
		s.authPage(w, http.StatusServiceUnavailable, "Too many sign-ins in progress", "Try again in a few minutes.")
		return
	}
	// Lax, not Strict: it must come back on the IdP's cross-site redirect. It
	// binds the callback to this browser, which stops login CSRF.
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Value: state, Path: "/", MaxAge: int(loginTTL.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	opts := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if acr := o.cfg.RequiredACR; len(acr) > 0 {
		opts = append(opts, oauth2.SetAuthURLParam("acr_values", strings.Join(acr, " ")))
	}
	http.Redirect(w, r, o.oauth2(p).AuthCodeURL(state, opts...), http.StatusFound)
}

// handleCallback completes sign-in: GET /auth/callback?code=...&state=...
func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	o := s.oidc
	if o == nil {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	if e := q.Get("error"); e != "" {
		s.authPage(w, http.StatusUnauthorized, "Sign-in was not completed", "The identity provider said: "+e+" "+q.Get("error_description"))
		return
	}
	c, err := r.Cookie(loginCookie)
	state := q.Get("state")
	if err != nil || state == "" || subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 {
		s.authPage(w, http.StatusBadRequest, "Sign-in expired", "Start again from the sign-in page.")
		return
	}
	o.mu.Lock()
	pl, ok := o.pending[state]
	delete(o.pending, state)
	o.mu.Unlock()
	if !ok || time.Now().After(pl.expires) {
		s.authPage(w, http.StatusBadRequest, "Sign-in expired", "Start again from the sign-in page.")
		return
	}
	p, err := o.getProvider()
	if err != nil {
		s.authPage(w, http.StatusBadGateway, "Sign-in is unavailable", "The identity provider could not be reached.")
		return
	}
	ctx, cancel := context.WithTimeout(context.WithValue(r.Context(), oauth2.HTTPClient, o.client), 15*time.Second)
	defer cancel()
	tok, err := o.oauth2(p).Exchange(ctx, q.Get("code"), oauth2.VerifierOption(pl.verifier))
	if err != nil {
		s.log.Warn("admin sign-in: code exchange failed", "err", err)
		s.authPage(w, http.StatusBadGateway, "Sign-in failed", "The identity provider rejected the sign-in.")
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	idt, err := p.Verifier(&oidc.Config{ClientID: o.cfg.ClientID}).Verify(ctx, rawID)
	if err != nil || subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(pl.nonce)) != 1 {
		s.log.Warn("admin sign-in: invalid ID token", "err", err)
		s.authPage(w, http.StatusUnauthorized, "Sign-in failed", "The identity provider returned an invalid token.")
		return
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		s.authPage(w, http.StatusUnauthorized, "Sign-in failed", "The identity provider returned an invalid token.")
		return
	}
	str := func(k string) string { v, _ := claims[k].(string); return v }
	name := cmpOr(str("name"), str("preferred_username"), str("email"), idt.Subject)
	ip := clientIP(r)
	if err := config.CheckAuthStrength(claims, o.cfg.RequiredACR, o.cfg.RequiredAMR); err != nil {
		s.log.Warn("admin sign-in: authentication not strong enough", "subject", idt.Subject, "ip", ip, "err", err)
		_ = s.audit.Record(r.Context(), storage.Actor{Subject: idt.Subject, Name: name, IP: ip}, "admin.login_denied", "", nil)
		s.authPage(w, http.StatusForbidden, "Stronger sign-in needed",
			"The admin console needs multi-factor sign-in. Sign in again with your second factor.")
		return
	}
	role := o.roleFrom(claims)
	if role == RoleNone {
		_ = s.audit.Record(r.Context(), storage.Actor{Subject: idt.Subject, Name: name, IP: ip}, "admin.login_denied", "", nil)
		s.authPage(w, http.StatusForbidden, "No access",
			"You signed in as "+name+", but your account is not in a group that grants access to the admin console.")
		return
	}
	token := randomToken()
	err = s.sessions.Create(r.Context(), token, storage.AdminSession{
		Subject: idt.Subject, Name: name, Email: str("email"), Role: role.String(), IP: ip,
		UserAgent: truncate(r.UserAgent(), 300), IDToken: rawID, ExpiresAt: time.Now().Add(sessionTTL),
	})
	if err != nil {
		s.log.Error("admin sign-in: storing session", "err", err)
		s.authPage(w, http.StatusInternalServerError, "Sign-in failed", "The session could not be stored.")
		return
	}
	s.log.Info("admin signed in", "subject", idt.Subject, "name", name, "role", role, "ip", ip)
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Path: "/", MaxAge: int(sessionTTL.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	// Continue with a same-site navigation from this page: browsers do not
	// send a SameSite=Strict cookie on a redirect chain that a cross-site page
	// (the IdP) started, so a 302 here would arrive signed out.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = continueTmpl.Execute(w, pl.returnTo)
}

var continueTmpl = template.Must(template.New("").Parse(`<!doctype html>
<meta charset="utf-8"><meta http-equiv="refresh" content="0;url={{.}}"><title>Signed in</title>
<p>Signed in. <a href="{{.}}">Continue</a></p>`))

// handleLogout ends the session: POST /auth/logout. The response may carry
// the IdP's end-session URL, to sign out there too.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(csrfHeader) != csrfValue {
		writeProblem(w, errForbidden("missing "+csrfHeader+" header"))
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	var logoutURL string
	if c, err := r.Cookie(sessionCookie); err == nil {
		if a, err := s.sessions.Delete(r.Context(), c.Value); err == nil && s.oidc != nil && a.IDToken != "" {
			logoutURL = s.oidc.endSessionURL(a.IDToken)
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"logout_url": logoutURL})
}

func (o *oidcAuth) endSessionURL(idToken string) string {
	p, err := o.getProvider()
	if err != nil {
		return ""
	}
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if p.Claims(&meta) != nil || meta.EndSession == "" {
		return ""
	}
	u, err := url.Parse(meta.EndSession)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("client_id", o.cfg.ClientID)
	if idToken != "" {
		q.Set("id_token_hint", idToken)
	}
	if ru, err := url.Parse(o.cfg.RedirectURL); err == nil {
		q.Set("post_logout_redirect_uri", ru.Scheme+"://"+ru.Host+"/")
	}
	u.RawQuery = q.Encode()
	return u.String()
}

var (
	errSignedOut = &apiError{Status: http.StatusUnauthorized, Title: "Not signed in"}
)

// authenticate identifies the caller from a bearer token or session cookie.
func (s *Server) authenticate(r *http.Request) (*Principal, error) {
	if h := r.Header.Get("Authorization"); h != "" {
		raw, ok := strings.CutPrefix(h, "Bearer ")
		if !ok || s.oidc == nil || s.oidc.cfg.APIAudience == "" {
			return nil, &apiError{Status: http.StatusUnauthorized, Title: "Bearer tokens are not accepted",
				Detail: "set admin.oidc.api_audience to allow API clients"}
		}
		p, err := s.oidc.getProvider()
		if err != nil {
			return nil, &apiError{Status: http.StatusServiceUnavailable, Title: "Identity provider unavailable"}
		}
		tok, err := p.Verifier(&oidc.Config{ClientID: s.oidc.cfg.APIAudience}).Verify(r.Context(), raw)
		if err != nil {
			return nil, &apiError{Status: http.StatusUnauthorized, Title: "Invalid bearer token"}
		}
		var claims map[string]any
		if err := tok.Claims(&claims); err != nil {
			return nil, &apiError{Status: http.StatusUnauthorized, Title: "Invalid bearer token"}
		}
		name, _ := claims["name"].(string)
		role := s.oidc.roleFrom(claims)
		// A token without the sign-in strength the console requires reads
		// but changes nothing, so machine clients can still monitor.
		if role > RoleViewer && config.CheckAuthStrength(claims, s.oidc.cfg.RequiredACR, s.oidc.cfg.RequiredAMR) != nil {
			role = RoleViewer
		}
		return &Principal{Subject: tok.Subject, Name: cmpOr(name, tok.Subject), Role: role,
			IP: clientIP(r), Bearer: true, expiry: tok.Expiry}, nil
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil, errSignedOut
	}
	active := r.Header.Get(backgroundHeader) == "" && r.URL.Path != statsStreamPath
	a, err := s.sessions.Get(r.Context(), c.Value, sessionIdle, active)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, errSignedOut
	}
	if err != nil {
		return nil, err
	}
	return &Principal{Subject: a.Subject, Name: a.Name, Email: a.Email, Role: parseRole(a.Role), IP: clientIP(r), token: c.Value}, nil
}

// stillValid re-checks a cookie session during a long-lived stream.
func (s *Server) stillValid(ctx context.Context, p *Principal) bool {
	if p.Bearer {
		return time.Now().Before(p.expiry)
	}
	_, err := s.sessions.Get(ctx, p.token, sessionIdle, false)
	return err == nil
}

func clientIP(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

func cmpOr(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

var authPageTmpl = template.Must(template.New("").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}} · Chat26 admin</title>
<style nonce="{{.Nonce}}">
body{font:16px/1.5 system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;background:#f4f5f8;color:#1b1c20}
main{max-width:28rem;padding:2rem;background:#fff;border-radius:16px;box-shadow:0 1px 3px #0002}
h1{font-size:1.25rem;margin:0 0 .5rem}a{color:#3a55c4}
@media (prefers-color-scheme:dark){body{background:#111318;color:#e3e3e8}main{background:#1d2027}a{color:#b6c4ff}}
</style>
<main><h1>{{.Title}}</h1><p>{{.Detail}}</p><p><a href="/auth/login">Sign in again</a></p></main></html>`))

var bannerPageTmpl = template.Must(template.New("").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in · Chat26 admin</title>
<style nonce="{{.Nonce}}">
body{font:16px/1.5 system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;background:#f4f5f8;color:#1b1c20}
main{max-width:36rem;padding:2rem;background:#fff;border-radius:16px;box-shadow:0 1px 3px #0002}
h1{font-size:1.25rem;margin:0 0 .5rem}p{white-space:pre-line}
button{font:inherit;padding:.5rem 1.25rem;border:0;border-radius:999px;background:#3a55c4;color:#fff;cursor:pointer}
@media (prefers-color-scheme:dark){body{background:#111318;color:#e3e3e8}main{background:#1d2027}button{background:#b6c4ff;color:#102a7a}}
</style>
<main><h1>Before you sign in</h1>{{range .Paras}}<p>{{.}}</p>{{end}}
<form method="get" action="/auth/login"><input type="hidden" name="return" value="{{.Return}}"><input type="hidden" name="ack" value="1">
<button type="submit">Accept and sign in</button></form></main></html>`))

// BannerParagraphs splits a sign-in banner into paragraphs at blank lines.
func BannerParagraphs(b string) []string {
	var out []string
	for p := range strings.SplitSeq(strings.ReplaceAll(b, "\r\n", "\n"), "\n\n") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (s *Server) bannerPage(w http.ResponseWriter, banner, ret string) {
	nonce := randomToken()[:22]
	setSecurityHeaders(w, nonce)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = bannerPageTmpl.Execute(w, map[string]any{"Paras": BannerParagraphs(banner), "Return": ret, "Nonce": nonce})
}

func (s *Server) authPage(w http.ResponseWriter, status int, title, detail string) {
	nonce := randomToken()[:22]
	setSecurityHeaders(w, nonce)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = authPageTmpl.Execute(w, map[string]string{"Title": title, "Detail": detail, "Nonce": nonce})
}
