package admin

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"xmppd/internal/c2s"
	"xmppd/internal/limits"
	"xmppd/internal/reports"
)

// XMPP is the client service as the moderation endpoints see it.
type XMPP interface {
	Sessions() []c2s.SessionInfo
	KickSession(full, reason string) bool
	KickUser(ctx context.Context, bare string) (int, error)
	Broadcast(text string) int
	AddBan(ctx context.Context, b limits.Ban) (limits.Ban, error)
}

func decodeBody(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return &apiError{Status: http.StatusBadRequest, Title: "Invalid request body", Detail: err.Error()}
	}
	return nil
}

var errNoXMPP = &apiError{Status: http.StatusServiceUnavailable, Title: "The XMPP service is not running in this process"}

// --- sessions ---

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out := []c2s.SessionInfo{}
	if s.XMPP != nil {
		if l := s.XMPP.Sessions(); l != nil {
			out = l
		}
	}
	if q := strings.ToLower(r.URL.Query().Get("q")); q != "" {
		f := out[:0:0]
		for _, in := range out {
			if strings.Contains(strings.ToLower(in.JID), q) || strings.Contains(in.IP, q) {
				f = append(f, in)
			}
		}
		out = f
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
	return nil
}

// kickSession ends one session; the client may sign in again.
func (s *Server) kickSession(w http.ResponseWriter, r *http.Request, p *Principal) error {
	reason, err := readReason(r)
	if err != nil {
		return err
	}
	full := r.PathValue("jid")
	if s.XMPP == nil || !s.XMPP.KickSession(full, reason) {
		return &apiError{Status: http.StatusNotFound, Title: "No such session", Detail: "it may already have ended"}
	}
	_ = s.audit.Record(r.Context(), p.actor(), "session.kick", full, map[string]any{"reason": reason})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// signOutUser ends every session of an account and revokes its FAST
// tokens, so clients must sign in with the password again.
func (s *Server) signOutUser(w http.ResponseWriter, r *http.Request, p *Principal) error {
	bare := r.PathValue("jid")
	if s.XMPP == nil {
		return errNoXMPP
	}
	reason, err := readReason(r)
	if err != nil {
		return err
	}
	if !strings.Contains(bare, "@") || strings.Contains(bare, "/") {
		return errBadRequest("an account address such as user@example.com is required")
	}
	n, err := s.XMPP.KickUser(r.Context(), bare)
	if err != nil {
		return err
	}
	_ = s.audit.Record(r.Context(), p.actor(), "user.sign_out", bare, map[string]any{"sessions": n, "reason": reason})
	writeJSON(w, http.StatusOK, map[string]any{"sessions_ended": n})
	return nil
}

// --- bans ---

func (s *Server) listBans(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out := []limits.Ban{}
	if s.Bans != nil {
		now := time.Now()
		for _, b := range s.Bans.List() {
			if b.Active(now) || r.URL.Query().Get("expired") == "true" {
				out = append(out, b)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"bans": out})
	return nil
}

type banRequest struct {
	Kind   string `json:"kind"`
	Target string `json:"target"`
	Reason string `json:"reason"`
	// Duration is how long the ban lasts, such as "24h"; empty is permanent.
	Duration string `json:"duration"`
}

func (s *Server) addBan(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if s.XMPP == nil || s.Bans == nil {
		return errNoXMPP
	}
	var req banRequest
	if err := decodeBody(r, &req); err != nil {
		return err
	}
	target, err := limits.NormalizeTarget(req.Kind, req.Target)
	if err != nil {
		return errBadRequest(err.Error())
	}
	if len(req.Reason) > 500 {
		return errBadRequest("reason is longer than 500 characters")
	}
	b := limits.Ban{Kind: req.Kind, Target: target, Reason: strings.TrimSpace(req.Reason), By: p.displayName()}
	if req.Duration != "" {
		d, err := time.ParseDuration(req.Duration)
		if err != nil || d <= 0 {
			return errBadRequest("duration must be a positive duration such as 30m or 24h")
		}
		t := time.Now().Add(d)
		b.Expires = &t
	}
	if req.Kind == limits.BanIP && p.IP.IsValid() && containsAddr(target, p.IP) {
		return errBadRequest("this ban would cover your own address")
	}
	saved, err := s.XMPP.AddBan(r.Context(), b)
	if err != nil {
		return err
	}
	_ = s.audit.Record(r.Context(), p.actor(), "ban.add", saved.Target, saved)
	writeJSON(w, http.StatusCreated, saved)
	return nil
}

func (s *Server) removeBan(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return errBadRequest("ban id must be a number")
	}
	reason, err := readReason(r)
	if err != nil {
		return err
	}
	var target string
	if s.Bans != nil {
		for _, b := range s.Bans.List() {
			if b.ID == id {
				target = b.Target
			}
		}
	}
	if target == "" {
		return &apiError{Status: http.StatusNotFound, Title: "No such ban"}
	}
	if ok, err := s.Bans.Remove(r.Context(), id); err != nil {
		return err
	} else if !ok {
		return &apiError{Status: http.StatusNotFound, Title: "No such ban"}
	}
	_ = s.audit.Record(r.Context(), p.actor(), "ban.remove", target, map[string]any{"id": id, "reason": reason})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// --- reports ---

func (s *Server) listReports(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out := []reports.Report{}
	if s.Reports != nil {
		l, err := s.Reports.List(r.Context(), r.URL.Query().Get("state") != "all", 500)
		if err != nil {
			return err
		}
		if l != nil {
			out = l
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": out})
	return nil
}

func (s *Server) resolveReport(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return errBadRequest("report id must be a number")
	}
	if s.Reports == nil {
		return &apiError{Status: http.StatusNotFound, Title: "No such report"}
	}
	ok, err := s.Reports.Resolve(r.Context(), id, p.displayName())
	if err != nil {
		return err
	}
	if !ok {
		return &apiError{Status: http.StatusNotFound, Title: "No such open report"}
	}
	_ = s.audit.Record(r.Context(), p.actor(), "report.resolve", strconv.FormatInt(id, 10), nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// --- broadcast ---

func (s *Server) broadcast(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if s.XMPP == nil {
		return errNoXMPP
	}
	var req struct {
		Text string `json:"text"`
	}
	if err := decodeBody(r, &req); err != nil {
		return err
	}
	text := strings.TrimSpace(req.Text)
	if text == "" || len(text) > 4000 {
		return errBadRequest("text must be between 1 and 4000 characters")
	}
	n := s.XMPP.Broadcast(text)
	_ = s.audit.Record(r.Context(), p.actor(), "broadcast", "", map[string]any{"text": text, "recipients": n})
	writeJSON(w, http.StatusOK, map[string]any{"recipients": n})
	return nil
}

// containsAddr reports whether the prefix target covers ip.
func containsAddr(target string, ip netip.Addr) bool {
	pfx, err := netip.ParsePrefix(target)
	return err == nil && pfx.Contains(ip.Unmap())
}

func (p *Principal) displayName() string {
	if p.Name != "" {
		return p.Name
	}
	return p.Subject
}
