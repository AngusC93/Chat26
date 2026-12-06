package chat

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"xmppd/internal/config"
)

func setup(t *testing.T, change func(*config.Runtime), fsys fstest.MapFS) (*config.Holder, http.Handler) {
	t.Helper()
	rt := config.Defaults("example.com")
	if change != nil {
		change(rt)
	}
	holder, err := config.NewHolder(1, rt)
	if err != nil {
		t.Fatal(err)
	}
	var h *Handler
	if fsys == nil {
		h, err = New(holder, nil)
	} else {
		h, err = New(holder, fsys)
	}
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	return holder, mux
}

func get(h http.Handler, path string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "https://chat.example.com"+path, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

var built = fstest.MapFS{
	"index.html":         {Data: []byte(`<xc-root ngCspNonce="__CSP_NONCE__"></xc-root>`)},
	"main-ABCDEFGH12.js": {Data: []byte("console.log(1)")},
	"widget.js":          {Data: []byte("customElements.define()")},
	"widget.html":        {Data: []byte(`<style nonce="__CSP_NONCE__"></style><xmpp-chat-widget bridge>`)},
}

func TestServesClient(t *testing.T) {
	holder, h := setup(t, func(r *config.Runtime) { r.ChatClient.Enabled = true }, built)

	w := get(h, "/chat/")
	if w.Code != 200 || strings.Contains(w.Body.String(), "__CSP_NONCE__") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("index: %d %q %v", w.Code, w.Body, w.Header())
	}
	csp := w.Header().Get("Content-Security-Policy")
	nonce := strings.TrimSuffix(strings.TrimPrefix(w.Body.String(), `<xc-root ngCspNonce="`), `"></xc-root>`)
	if !strings.Contains(csp, "'nonce-"+nonce+"'") || !strings.HasSuffix(csp, "frame-ancestors 'self'") ||
		!strings.Contains(csp, "connect-src 'self' https: wss:") || strings.Contains(csp, "unsafe") {
		t.Fatalf("csp %q (nonce %q)", csp, nonce)
	}
	if w.Header().Get("Cross-Origin-Opener-Policy") != "same-origin-allow-popups" {
		t.Fatalf("COOP %q", w.Header().Get("Cross-Origin-Opener-Policy"))
	}
	// The isolated widget's page, with a fresh nonce matching its CSP; other
	// client-side routes get index.html; files are files; missing files 404.
	for _, p := range []string{"/chat/widget", "/chat/widget.html"} {
		w := get(h, p)
		body := w.Body.String()
		csp := w.Header().Get("Content-Security-Policy")
		if w.Code != 200 || !strings.Contains(body, "xmpp-chat-widget bridge") || strings.Contains(body, "__CSP_NONCE__") ||
			!strings.Contains(csp, "'nonce-"+strings.Split(strings.Split(body, `nonce="`)[1], `"`)[0]+"'") ||
			w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d %q %q", p, w.Code, body, csp)
		}
		// The sign-in popup returns here and must keep its opener (the iframe).
		if coop := w.Header().Get("Cross-Origin-Opener-Policy"); coop != "unsafe-none" {
			t.Fatalf("%s: COOP %q", p, coop)
		}
	}
	if w := get(h, "/chat/c/somewhere"); w.Code != 200 || !strings.Contains(w.Body.String(), "xc-root") {
		t.Fatalf("client route: %d", w.Code)
	}
	if w := get(h, "/chat/main-ABCDEFGH12.js"); w.Code != 200 || !strings.Contains(w.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("hashed asset: %d %v", w.Code, w.Header())
	}
	if w := get(h, "/chat/widget.js"); w.Code != 200 || w.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("widget.js: %d %v", w.Code, w.Header())
	}
	if w := get(h, "/chat/missing.js"); w.Code != 404 {
		t.Fatalf("missing file: %d", w.Code)
	}
	if w := get(h, "/chat/../../etc/passwd"); w.Code == 200 && !strings.Contains(w.Body.String(), "xc-root") {
		t.Fatalf("path escape served %q", w.Body)
	}
	if w := get(h, "/chat"); w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != "/chat/" {
		t.Fatalf("redirect: %d %v", w.Code, w.Header())
	}

	// Embedding origins apply live.
	rt := *holder.Load().Runtime
	rt.Web.FrameAncestors = []string{"https://intranet.example.com", "https://app.example.org"}
	if _, err := holder.Apply(2, &rt); err != nil {
		t.Fatal(err)
	}
	if csp := get(h, "/chat/").Header().Get("Content-Security-Policy"); !strings.HasSuffix(csp, "frame-ancestors 'self' https://intranet.example.com https://app.example.org") {
		t.Fatalf("frame-ancestors not updated: %q", csp)
	}

	// Switched off: nothing under /chat/, but discovery stays.
	rt.ChatClient.Enabled = false
	if _, err := holder.Apply(3, &rt); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/chat/", "/chat/widget.js", "/chat/main-ABCDEFGH12.js"} {
		if w := get(h, p); w.Code != 404 {
			t.Fatalf("disabled %s: %d", p, w.Code)
		}
	}
	if w := get(h, "/.well-known/xmpp-login.json"); w.Code != 200 {
		t.Fatalf("discovery while disabled: %d", w.Code)
	}
}

func TestNotBuilt(t *testing.T) {
	_, h := setup(t, func(r *config.Runtime) { r.ChatClient.Enabled = true }, nil)
	if w := get(h, "/chat/"); w.Code != 404 || !strings.Contains(w.Body.String(), "make ui") {
		t.Fatalf("got %d %q", w.Code, w.Body)
	}
}

func TestLoginDiscovery(t *testing.T) {
	login := func(h http.Handler) LoginInfo {
		t.Helper()
		w := get(h, "/.well-known/xmpp-login.json", "Origin", "https://elsewhere.example")
		if w.Code != 200 || w.Header().Get("Access-Control-Allow-Origin") != "*" || w.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("discovery: %d %v", w.Code, w.Header())
		}
		var info LoginInfo
		if err := json.Unmarshal(w.Body.Bytes(), &info); err != nil {
			t.Fatal(err)
		}
		return info
	}

	// Nothing configured: the directory password, and no client to link to.
	_, h := setup(t, nil, nil)
	if info := login(h); len(info.Methods) != 1 || info.Methods[0].Kind != "password" || info.Client != "" {
		t.Fatalf("default: %+v", info)
	}

	_, h = setup(t, func(r *config.Runtime) {
		r.ChatClient.Enabled = true
		r.ChatClient.SSO = config.SSOConfig{Issuer: "https://id.example.com", ClientID: "chat", CAFile: "/secret/path/ca.pem", Audiences: []string{"x"}}
	}, nil)
	info := login(h)
	want := []LoginMethod{
		{Name: "sso", Kind: "oidc", Label: "Single sign-on", Issuer: "https://id.example.com", ClientID: "chat", Scopes: []string{"openid", "profile"}},
		{Name: "password", Kind: "password", Label: "Password"},
	}
	got, _ := json.Marshal(info.Methods)
	exp, _ := json.Marshal(want)
	if string(got) != string(exp) || info.Client != "https://chat.example.com/chat/" || info.Domain == "" {
		t.Fatalf("methods:\n got %s\nwant %s\nclient %q", got, exp, info.Client)
	}
	// Server-side details never leave the server.
	raw := get(h, "/.well-known/xmpp-login.json").Body.String()
	if strings.Contains(raw, "ca.pem") || strings.Contains(raw, "audiences") {
		t.Fatalf("leaks server-side settings: %s", raw)
	}

	r := httptest.NewRequest("OPTIONS", "https://chat.example.com/.well-known/xmpp-login.json", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent || w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("preflight: %d %v", w.Code, w.Header())
	}

	// SSO only, with its own label and scopes: no password form.
	_, h = setup(t, func(r *config.Runtime) {
		r.ChatClient.SSO = config.SSOConfig{Label: "Contoso", Issuer: "https://login.contoso.example", ClientID: "c2", Scopes: []string{"openid", "xmpp:client:normal"}}
		r.ChatClient.SSOOnly = true
	}, nil)
	got, _ = json.Marshal(login(h).Methods)
	if exp := `[{"name":"sso","kind":"oidc","label":"Contoso","issuer":"https://login.contoso.example","client_id":"c2","scopes":["openid","xmpp:client:normal"]}]`; string(got) != exp {
		t.Fatalf("sso only:\n got %s\nwant %s", got, exp)
	}

	// The idle lock (ISM-0428) and sign-in banner (ISM-0408) are published.
	_, h = setup(t, func(r *config.Runtime) {
		r.ChatClient.IdleLock = config.Duration(15 * time.Minute)
		r.Web.SignInBanner = "Authorised use only."
	}, nil)
	if info := login(h); info.IdleLockSeconds != 900 || info.Banner != "Authorised use only." {
		t.Fatalf("idle lock %d, banner %q", info.IdleLockSeconds, info.Banner)
	}
}
