package admin

import (
	"errors"
	"html/template"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"xmppd/internal/storage"
)

// Break-glass sign-in: `chat26 admin login` stores a one-time code and prints
// it with the address of /auth/break-glass. That page asks for the code, so
// it never appears in a URL, browser history or proxy log (ASVS finding A3);
// submitting it redeems the code and starts a normal console session with
// the role and lifetime the command chose. Failed attempts are limited per
// address (A4). Issuing and redeeming are both audited.

// maxBreakGlassSession caps the session a code can start.
const maxBreakGlassSession = 4 * time.Hour

var breakGlassTmpl = template.Must(template.New("").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Emergency sign-in · Chat26 admin</title>
<style nonce="{{.Nonce}}">
body{font:16px/1.5 system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;background:#f4f5f8;color:#1b1c20}
main{max-width:28rem;padding:2rem;background:#fff;border-radius:16px;box-shadow:0 1px 3px #0002}
h1{font-size:1.25rem;margin:0 0 .5rem}
button{font:inherit;padding:.5rem 1.25rem;border:0;border-radius:999px;background:#3a55c4;color:#fff;cursor:pointer}
@media (prefers-color-scheme:dark){body{background:#111318;color:#e3e3e8}main{background:#1d2027}button{background:#b6c4ff;color:#102269}}
</style>
<main><h1>Emergency sign-in</h1>
<p>This link was made with <code>chat26 admin login</code> on the server. It signs you in without the identity provider, once. Everything you do is recorded in the audit log.</p>
<form method="post" action="/auth/break-glass"><p><label for="code">Code printed by the command</label><br><input id="code" name="code" required autocomplete="off" spellcheck="false" maxlength="128" size="44"></p><button type="submit">Sign in</button></form>
</main></html>`))

func (s *Server) handleBreakGlassPage(w http.ResponseWriter, r *http.Request) {
	nonce := randomToken()[:22]
	setSecurityHeaders(w, nonce)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = breakGlassTmpl.Execute(w, map[string]string{"Nonce": nonce})
}

func (s *Server) handleBreakGlass(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.breakGlassFails.allow(ip, time.Now()) {
		s.log.Warn("break-glass sign-in refused: too many failures", "ip", ip)
		s.authPage(w, http.StatusTooManyRequests, "Too many attempts", "Wait a few minutes before trying again.")
		return
	}
	code := strings.TrimSpace(r.PostFormValue("code"))
	c, err := s.sessions.RedeemBreakGlass(r.Context(), code)
	if errors.Is(err, storage.ErrNotFound) || code == "" {
		s.breakGlassFails.fail(ip, time.Now())
		s.log.Warn("break-glass sign-in with an unknown, used or expired code", "ip", ip)
		_ = s.audit.Record(r.Context(), storage.Actor{Subject: "break-glass", IP: ip}, "admin.login_denied", "", map[string]any{"break_glass": true})
		s.authPage(w, http.StatusUnauthorized, "Link not valid", "This sign-in link has been used or has expired. Run chat26 admin login again for a new one.")
		return
	}
	if err != nil {
		s.log.Error("break-glass sign-in", "err", err)
		s.authPage(w, http.StatusInternalServerError, "Sign-in failed", "The code could not be checked.")
		return
	}
	ttl := min(c.SessionTTL, maxBreakGlassSession)
	name := "Emergency access (" + c.IssuedBy + ")"
	token := randomToken()
	if err := s.sessions.Create(r.Context(), token, storage.AdminSession{
		Subject: "break-glass:" + c.IssuedBy, Name: name, Role: parseRole(c.Role).String(), IP: ip,
		UserAgent: truncate(r.UserAgent(), 300), ExpiresAt: time.Now().Add(ttl),
	}); err != nil {
		s.log.Error("break-glass sign-in: storing session", "err", err)
		s.authPage(w, http.StatusInternalServerError, "Sign-in failed", "The session could not be stored.")
		return
	}
	s.log.Warn("break-glass sign-in", "issued_by", c.IssuedBy, "role", c.Role, "reason", c.Reason, "ip", ip, "session", ttl)
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Path: "/", MaxAge: int(ttl.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = continueTmpl.Execute(w, "/")
}

// Failed break-glass attempts allowed per address in failWindow.
const (
	maxBreakGlassFails = 5
	failWindow         = 15 * time.Minute
	maxFailAddrs       = 10000
)

// failLimiter counts failed attempts per address in a fixed window.
type failLimiter struct {
	mu sync.Mutex
	m  map[netip.Addr]failWin
}

type failWin struct {
	start time.Time
	n     int
}

func (l *failLimiter) allow(ip netip.Addr, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, ok := l.m[ip]
	return !ok || now.Sub(f.start) >= failWindow || f.n < maxBreakGlassFails
}

func (l *failLimiter) fail(ip netip.Addr, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[netip.Addr]failWin{}
	}
	if len(l.m) >= maxFailAddrs {
		for k, f := range l.m {
			if now.Sub(f.start) >= failWindow {
				delete(l.m, k)
			}
		}
		if len(l.m) >= maxFailAddrs {
			clear(l.m) // a flood from many addresses: start again
		}
	}
	f := l.m[ip]
	if now.Sub(f.start) >= failWindow {
		f = failWin{start: now}
	}
	f.n++
	l.m[ip] = f
}
