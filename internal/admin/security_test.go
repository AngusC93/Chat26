package admin

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
)

// recordCookies keeps every Set-Cookie header the server sends.
type recordCookies struct {
	next http.RoundTripper
	seen []*http.Cookie
}

func (r *recordCookies) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.next.RoundTrip(req)
	if err == nil {
		r.seen = append(r.seen, resp.Cookies()...)
	}
	return resp, err
}

// TestCookieFlags checks every cookie the sign-in flow and logout set: TLS
// only, out of reach of scripts, host-only, and SameSite=Strict for the
// session (Lax only for the short-lived login state, which must survive
// the identity provider's redirect back).
func TestCookieFlags(t *testing.T) {
	h := newHarness(t)
	rec := &recordCookies{next: h.ts.Client().Transport}
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Transport: rec}
	h.idp.as(map[string]any{"sub": "cookie", "groups": []string{"staff"}})
	resp, err := c.Get(h.ts.URL + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if r := h.do(c, "POST", "/auth/logout", "", csrf...); r.Status != 200 {
		t.Fatalf("logout: %d", r.Status)
	}
	want := map[string]http.SameSite{sessionCookie: http.SameSiteStrictMode, loginCookie: http.SameSiteLaxMode}
	seen := map[string]int{}
	for _, ck := range rec.seen {
		if !strings.Contains(h.ts.URL, "127.0.0.1") {
			t.Fatalf("unexpected test URL %s", h.ts.URL)
		}
		same, ok := want[ck.Name]
		if !ok {
			t.Errorf("unexpected cookie %q", ck.Name)
			continue
		}
		seen[ck.Name]++
		if !ck.Secure || !ck.HttpOnly || ck.SameSite != same || ck.Path != "/" || ck.Domain != "" {
			t.Errorf("cookie %s: Secure=%v HttpOnly=%v SameSite=%v Path=%q Domain=%q", ck.Name, ck.Secure, ck.HttpOnly, ck.SameSite, ck.Path, ck.Domain)
		}
	}
	// Login state set and cleared; session set and cleared at logout.
	if seen[loginCookie] != 2 || seen[sessionCookie] != 2 {
		t.Fatalf("cookies seen: %v", seen)
	}
}

// TestNoSecretsInResponses stores secrets in the config and then reads
// every GET endpoint as an admin: neither the plaintext nor the sealed
// form may appear anywhere.
func TestNoSecretsInResponses(t *testing.T) {
	h := newHarness(t)
	admin := h.browser(map[string]any{"sub": "sweep", "groups": []string{"admins"}})
	got := h.do(admin, "GET", "/api/v1/config", "")
	cfg := got.Body["config"].(map[string]any)
	const ldapPW, compPW = "sweep-ldap-pw-8c1f", "sweep-component-pw-27ad"
	cfg["ldap"].(map[string]any)["bind_password"] = map[string]any{"plain": ldapPW}
	cfg["components"] = []any{map[string]any{"domain": "bot.example.com", "secret": map[string]any{"plain": compPW}}}
	body, _ := json.Marshal(map[string]any{"config": cfg, "comment": "secrets sweep"})
	if put := h.do(admin, "PUT", "/api/v1/config", string(body), with(csrf, "If-Match", got.Header.Get("ETag"))...); put.Status != 200 {
		t.Fatalf("put: %d %s", put.Status, put.Raw)
	}
	snap := h.holder.Load()
	if !snap.LDAP.BindPassword.IsSet() || !snap.Components[0].Secret.IsSet() {
		t.Fatalf("secrets not stored: %+v %+v", snap.LDAP.BindPassword, snap.Components[0].Secret)
	}
	forbidden := []string{ldapPW, compPW, snap.LDAP.BindPassword.Enc, snap.Components[0].Secret.Enc, `"enc"`}

	placeholder := strings.NewReplacer("{jid}", "nobody@example.com", "{id}", "1", "{nick}", "nobody")
	paths := []string{"/api/v1/config/versions/2", "/api/v1/config/export"}
	for _, rt := range h.srv.routes() {
		if rt.method == "GET" {
			paths = append(paths, placeholder.Replace(rt.path))
		}
	}
	for _, p := range paths {
		req, _ := http.NewRequest("GET", h.ts.URL+p, nil)
		resp, err := admin.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var raw []byte
		if resp.Header.Get("Content-Type") == "text/event-stream" {
			buf := make([]byte, 64<<10)
			n, _ := resp.Body.Read(buf) // the first event
			raw = buf[:n]
		} else {
			raw, _ = io.ReadAll(resp.Body)
		}
		resp.Body.Close()
		if !snap.Components[0].Secret.IsSet() {
			t.Fatalf("GET %s wiped the live component secret", p)
		}
		for _, f := range forbidden {
			if strings.Contains(string(raw), f) {
				t.Errorf("GET %s (%d) exposes %q", p, resp.StatusCode, f)
			}
		}
	}
}
