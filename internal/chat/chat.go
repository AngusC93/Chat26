// Package chat serves the web chat client and its sign-in discovery on the
// HTTPS listener, next to /xmpp-websocket and file upload.
//
//   - /chat/ is the client (and /chat/widget the embeddable widget's
//     isolated mode), served only while chat_client.enabled is on. Its CSP
//     lets the sites in web.frame_ancestors embed it, read live.
//   - /.well-known/xmpp-login.json lists the sign-in methods the client
//     offers for this server (single sign-on and/or the password), for any
//     client on any origin.
package chat

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"

	"xmppd/internal/config"
)

// Prefix is where the client is served.
const Prefix = "/chat/"

// noncePlaceholder in index.html is replaced per response with the CSP
// nonce (Angular reads it from the ngCspNonce attribute).
const noncePlaceholder = "__CSP_NONCE__"

// hashed matches build outputs with a content hash in the name, which can
// be cached forever.
var hashed = regexp.MustCompile(`-[A-Za-z0-9_]{8,}\.(js|css|woff2?|svg|png)$`)

// Handler serves the client from fsys (nil: not built into this binary).
type Handler struct {
	Config *config.Holder
	fsys   fs.FS
	index  []byte
	widget []byte // widget.html, the isolated widget's page (nil if not built)
	files  http.Handler
}

// New returns the handler for the client in fsys, which may be nil.
func New(cfg *config.Holder, fsys fs.FS) (*Handler, error) {
	h := &Handler{Config: cfg, fsys: fsys}
	if fsys == nil {
		return h, nil
	}
	idx, err := fs.ReadFile(fsys, "index.html")
	if err != nil {
		return nil, err
	}
	h.index, h.files = idx, http.FileServerFS(fsys)
	h.widget, _ = fs.ReadFile(fsys, "widget.html")
	return h, nil
}

// Register adds the client and discovery routes to mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.Handle(Prefix, h)
	mux.HandleFunc("GET /chat", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, Prefix, http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /.well-known/xmpp-login.json", h.serveLogin)
	mux.HandleFunc("OPTIONS /.well-known/xmpp-login.json", h.serveLogin)
	mux.HandleFunc("GET /.well-known/security.txt", h.serveSecurityTxt)
}

// serveSecurityTxt is RFC 9116's security.txt, from web.security_contacts
// and web.security_policy. Expires is kept a year ahead: the file is made
// from live configuration, so it is current while the contacts are.
func (h *Handler) serveSecurityTxt(w http.ResponseWriter, r *http.Request) {
	web := h.Config.Load().Web
	if len(web.SecurityContacts) == 0 {
		http.NotFound(w, r)
		return
	}
	var b strings.Builder
	for _, c := range web.SecurityContacts {
		b.WriteString("Contact: " + c + "\n")
	}
	b.WriteString("Expires: " + time.Now().UTC().AddDate(1, 0, 0).Truncate(24*time.Hour).Format(time.RFC3339) + "\n")
	if web.SecurityPolicy != "" {
		b.WriteString("Policy: " + web.SecurityPolicy + "\n")
	}
	b.WriteString("Preferred-Languages: en\n")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	io.WriteString(w, b.String())
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.Config.Load().ChatClient.Enabled {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	nonce := newNonce()
	h.securityHeaders(w, nonce)
	if h.fsys == nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`<!doctype html><meta charset="utf-8"><title>Chat</title>` +
			`<p>The web chat client has not been built into this server. Run <code>make ui</code> and rebuild.</p>`))
		return
	}
	p := strings.TrimPrefix(path.Clean("/"+strings.TrimPrefix(r.URL.Path, Prefix)), "/")
	// The isolated widget's page, with this response's nonce like index.html.
	if (p == "widget" || p == "widget.html") && h.widget != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		// It is also where the isolated widget's sign-in popup returns. That
		// popup's opener is the iframe, under another site's page: with any
		// COOP but unsafe-none the browser would cut the popup off from it.
		// A cross-origin opener gains nothing: the popup hand-over posts only
		// to a same-origin opener, and the bridge only talks to a parent frame.
		w.Header().Set("Cross-Origin-Opener-Policy", "unsafe-none")
		w.Write(bytes.ReplaceAll(h.widget, []byte(noncePlaceholder), []byte(nonce)))
		return
	}
	if p != "" && p != "index.html" {
		if fi, err := fs.Stat(h.fsys, p); err == nil && !fi.IsDir() {
			if hashed.MatchString(p) {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else {
				w.Header().Set("Cache-Control", "no-cache")
			}
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/" + p
			h.files.ServeHTTP(w, r2)
			return
		}
		if path.Ext(p) != "" {
			http.NotFound(w, r)
			return
		}
	}
	// Client-side routes (/chat/widget, /chat/c/…) get index.html.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(bytes.ReplaceAll(h.index, []byte(noncePlaceholder), []byte(nonce)))
}

// securityHeaders is the client's CSP. Unlike the admin console it may
// connect anywhere over TLS (other servers' WebSocket and host-meta, OIDC
// providers, uploads) and show images and media from them, and it may be
// framed by the sites in web.frame_ancestors.
func (h *Handler) securityHeaders(w http.ResponseWriter, nonce string) {
	ancestors := "'self'"
	others := h.Config.Load().Web.FrameAncestors
	for _, o := range others {
		ancestors += " " + o
	}
	hd := w.Header()
	// ISM-1424. The header can name no other origin: with sites allowed to
	// frame the widget it would block them in browsers that honour it over
	// the CSP, so then frame-ancestors alone decides.
	if len(others) == 0 {
		hd.Set("X-Frame-Options", "SAMEORIGIN")
	}
	hd.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'nonce-"+nonce+"'; "+
		"img-src 'self' data: blob: https:; media-src 'self' blob: https:; font-src 'self'; "+
		"connect-src 'self' https: wss:; worker-src 'self' blob:; frame-src 'self'; object-src 'none'; "+
		"base-uri 'self'; form-action 'self'; frame-ancestors "+ancestors)
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Referrer-Policy", "no-referrer")
	// Sign-in popups return to this origin through the IdP, so the opener
	// must survive cross-origin navigation in the popup.
	hd.Set("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
	hd.Set("Strict-Transport-Security", "max-age=31536000")
}

// LoginMethod is one entry of /.well-known/xmpp-login.json.
type LoginMethod struct {
	Name     string   `json:"name"`
	Kind     string   `json:"kind"`
	Label    string   `json:"label"`
	Issuer   string   `json:"issuer,omitempty"`
	ClientID string   `json:"client_id,omitempty"`
	Scopes   []string `json:"scopes,omitempty"`
}

// LoginInfo is the body of /.well-known/xmpp-login.json.
type LoginInfo struct {
	// Methods are the sign-in options, in the order to show them.
	Methods []LoginMethod `json:"methods"`
	// Client is the URL of this server's web client, when it serves one.
	Client string `json:"client,omitempty"`
	// Domain is the XMPP domain to sign in to (the server's default), which
	// may differ from the web host name.
	Domain string `json:"domain,omitempty"`
	// IdleLockSeconds is how long the web clients wait without input before
	// signing out (ISM-0428); absent when off.
	IdleLockSeconds int `json:"idle_lock_seconds,omitempty"`
	// Banner is shown before sign-in (ISM-0408): plain text, paragraphs
	// separated by blank lines.
	Banner string `json:"banner,omitempty"`
}

// serveLogin lists the sign-in methods. It is public (no secrets: OIDC web
// clients are public PKCE clients) and readable from any origin, so a
// client served elsewhere can add an account on this server.
func (h *Handler) serveLogin(w http.ResponseWriter, r *http.Request) {
	hd := w.Header()
	hd.Set("Access-Control-Allow-Origin", "*")
	hd.Set("Access-Control-Allow-Methods", "GET")
	hd.Set("Cache-Control", "max-age=300")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	rt := h.Config.Load()
	cc := rt.ChatClient
	info := LoginInfo{Methods: []LoginMethod{}, IdleLockSeconds: int(cc.IdleLock.D().Seconds()),
		Banner: rt.Web.SignInBanner}
	if len(rt.Server.Domains) > 0 {
		info.Domain = rt.Server.Domains[0]
	}
	if sso := cc.SSO; sso.Configured() {
		label := sso.Label
		if label == "" {
			label = "Single sign-on"
		}
		info.Methods = append(info.Methods, LoginMethod{Name: "sso", Kind: "oidc", Label: label,
			Issuer: sso.Issuer, ClientID: sso.ClientID, Scopes: Scopes(sso)})
	}
	if (!cc.SSOOnly && !cc.RefusePasswords) || !cc.SSO.Configured() {
		info.Methods = append(info.Methods, LoginMethod{Name: "password", Kind: "password", Label: "Password"})
	}
	if cc.Enabled {
		info.Client = "https://" + r.Host + Prefix
	}
	hd.Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(info)
}

// Scopes are the scopes the web client asks for at the SSO provider.
func Scopes(m config.SSOConfig) []string {
	if len(m.Scopes) > 0 {
		return m.Scopes
	}
	return []string{"openid", "profile"}
}

func newNonce() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
