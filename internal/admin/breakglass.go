package admin

import (
	"errors"
	"html/template"
	"net/http"
	"time"

	"xmppd/internal/storage"
)

// Break-glass sign-in: `xmppd admin login` stores a one-time code and prints
// a link to /auth/break-glass. Opening the link shows a confirmation page
// (so link previews and scanners cannot use the code up); confirming
// redeems the code and starts a normal console session with the role and
// lifetime the command chose. Issuing and redeeming are both audited.

// maxBreakGlassSession caps the session a code can start.
const maxBreakGlassSession = 4 * time.Hour

var breakGlassTmpl = template.Must(template.New("").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Emergency sign-in · xmppd admin</title>
<style nonce="{{.Nonce}}">
body{font:16px/1.5 system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;background:#f4f5f8;color:#1b1c20}
main{max-width:28rem;padding:2rem;background:#fff;border-radius:16px;box-shadow:0 1px 3px #0002}
h1{font-size:1.25rem;margin:0 0 .5rem}
button{font:inherit;padding:.5rem 1.25rem;border:0;border-radius:999px;background:#3a55c4;color:#fff;cursor:pointer}
@media (prefers-color-scheme:dark){body{background:#111318;color:#e3e3e8}main{background:#1d2027}button{background:#b6c4ff;color:#102269}}
</style>
<main><h1>Emergency sign-in</h1>
<p>This link was made with <code>xmppd admin login</code> on the server. It signs you in without the identity provider, once. Everything you do is recorded in the audit log.</p>
<form method="post" action="/auth/break-glass"><input type="hidden" name="code" value="{{.Code}}"><button type="submit">Sign in</button></form>
</main></html>`))

func (s *Server) handleBreakGlassPage(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	if code == "" || len(code) > 128 {
		s.authPage(w, http.StatusBadRequest, "Invalid link", "Run xmppd admin login on the server to get a sign-in link.")
		return
	}
	nonce := randomToken()[:22]
	setSecurityHeaders(w, nonce)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = breakGlassTmpl.Execute(w, map[string]string{"Nonce": nonce, "Code": code})
}

func (s *Server) handleBreakGlass(w http.ResponseWriter, r *http.Request) {
	code := r.PostFormValue("code")
	ip := clientIP(r)
	c, err := s.sessions.RedeemBreakGlass(r.Context(), code)
	if errors.Is(err, storage.ErrNotFound) || code == "" {
		s.log.Warn("break-glass sign-in with an unknown, used or expired code", "ip", ip)
		_ = s.audit.Record(r.Context(), storage.Actor{Subject: "break-glass", IP: ip}, "admin.login_denied", "", map[string]any{"break_glass": true})
		s.authPage(w, http.StatusUnauthorized, "Link not valid", "This sign-in link has been used or has expired. Run xmppd admin login again for a new one.")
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
