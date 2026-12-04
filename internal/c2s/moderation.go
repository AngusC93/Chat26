package c2s

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"sort"
	"strings"
	"time"

	"xmppd/internal/jid"
	"xmppd/internal/limits"
	"xmppd/internal/mam"
	"xmppd/internal/reports"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// Moderation: spam reports (XEP-0377), bans, the message of the day and
// broadcasts, and the session controls the admin console uses.

const (
	nsReporting  = "urn:xmpp:reporting:1"
	nsReporting0 = "urn:xmpp:reporting:0"
	motdKind     = "motd"
	maxReportMsg = 20
)

// --- spam reports ---

type pendingReport struct {
	reported  jid.JID
	reason    string
	text      string
	stanzaIDs []string
}

// parseReport reads a report attached to a block item: urn:xmpp:reporting:1
// (reason attribute), or the older :0 (a <spam/> or <abuse/> child).
func parseReport(reported jid.JID, item *xmlstream.Element) (pendingReport, bool) {
	r := pendingReport{reported: reported}
	if rep := item.Child(nsReporting, "report"); rep != nil {
		switch rep.Attr("reason") {
		case "urn:xmpp:reporting:spam":
			r.reason = "spam"
		case "urn:xmpp:reporting:abuse":
			r.reason = "abuse"
		default:
			r.reason = "other"
		}
		if t := rep.Child(nsReporting, "text"); t != nil {
			r.text = t.Text()
		}
		for _, c := range rep.Elements() {
			if c.Space == mam.NSSID && c.Local == "stanza-id" && len(r.stanzaIDs) < maxReportMsg {
				r.stanzaIDs = append(r.stanzaIDs, c.Attr("id"))
			}
		}
		return r, true
	}
	if rep := item.Child(nsReporting0, "report"); rep != nil {
		r.reason = "spam"
		if rep.Child(nsReporting0, "abuse") != nil {
			r.reason = "abuse"
		}
		if t := rep.Child(nsReporting0, "text"); t != nil {
			r.text = t.Text()
		}
		return r, true
	}
	return r, false
}

// fileReports stores reports, with the reported messages copied from the
// reporter's own archive so moderators see what was sent.
func (srv *Server) fileReports(user jid.JID, rs []pendingReport) {
	if srv.Reports == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, r := range rs {
		rep := reports.Report{Reporter: user.String(), Reported: r.reported.String(), Reason: r.reason, Text: r.text, Messages: []string{}}
		if len(r.stanzaIDs) > 0 {
			es, _, err := srv.MAM.Query(ctx, mam.Query{Archive: user.String(), IDs: r.stanzaIDs, Max: maxReportMsg})
			if err == nil {
				for _, e := range es {
					if e.WithBare == r.reported.Bare().String() {
						rep.Messages = append(rep.Messages, string(e.Stanza))
					}
				}
			}
		}
		if len(rep.Text) > 2000 {
			rep.Text = rep.Text[:2000]
		}
		saved, err := srv.Reports.Add(ctx, rep)
		if err != nil {
			srv.Log.Error("storing report", "err", err)
			continue
		}
		srv.Log.Info("report filed", "id", saved.ID, "reporter", rep.Reporter, "reported", rep.Reported, "reason", rep.Reason)
	}
}

// --- bans ---

// admit decides whether to accept a connection from ip: not banned, and
// within limits.max_conns_per_ip. A true result holds a connection slot.
func (srv *Server) admit(ip netip.Addr) bool {
	if srv.Bans != nil && srv.Bans.IP(ip) != nil {
		srv.Log.Debug("connection from a banned address refused", "ip", ip)
		return false
	}
	if !srv.conns.Acquire(ip, srv.Config.Load().Limits.MaxConnsPerIP) {
		srv.Log.Warn("too many connections from one address", "ip", ip)
		return false
	}
	return true
}

// banned returns the ban on a local account, if any.
func (srv *Server) banned(local, domain string) *limits.Ban {
	if srv.Bans == nil {
		return nil
	}
	return srv.Bans.Account(strings.ToLower(local + "@" + domain))
}

// AddBan stores a ban and ends the sessions it covers.
func (srv *Server) AddBan(ctx context.Context, b limits.Ban) (limits.Ban, error) {
	saved, err := srv.Bans.Add(ctx, b)
	if err != nil {
		return saved, err
	}
	reason := "banned"
	if saved.Reason != "" {
		reason += ": " + saved.Reason
	}
	switch saved.Kind {
	case limits.BanAccount:
		if j, err := jid.Parse(saved.Target); err == nil {
			srv.kickAccount(j, "not-authorized", reason)
		}
	case limits.BanIP:
		p, _ := netip.ParsePrefix(saved.Target)
		for _, r := range srv.Router.Table.All() {
			if ss, ok := r.(*session); ok && p.Contains(ss.ip) {
				ss.kick("policy-violation", reason)
			}
		}
		srv.Relay.CloseWhere(func(_ string, ip netip.Addr) bool { return ip.IsValid() && p.Contains(ip) }, reason)
	}
	return saved, nil
}

func (srv *Server) kickAccount(bare jid.JID, cond, text string) int {
	n := srv.Relay.CloseUser(bare.String(), text)
	for _, r := range srv.Router.Table.Resources(bare) {
		if ss, ok := r.(*session); ok {
			ss.kick(cond, text)
			n++
		}
	}
	return n
}

// --- sessions, for the admin console ---

// SessionInfo describes a bound session.
type SessionInfo struct {
	JID       string `json:"jid"`
	IP        string `json:"ip"`
	Transport string `json:"transport"` // tcp or websocket
	Available bool   `json:"available"`
	Priority  int    `json:"priority"`
	// State is active, inactive (XEP-0352) or waiting (dropped, resumable).
	State        string `json:"state"`
	SM           bool   `json:"stream_management"`
	Resumable    bool   `json:"resumable"`
	Unacked      int    `json:"unacked"`
	Carbons      bool   `json:"carbons"`
	ConnectedFor string `json:"connected_for"`
	// Relay is the destination of a relayed connection (transport relay).
	Relay string `json:"relay,omitempty"`
}

// Sessions lists every bound session, sorted by JID.
func (srv *Server) Sessions() []SessionInfo {
	var out []SessionInfo
	for _, r := range srv.Router.Table.All() {
		ss, ok := r.(*session)
		if !ok {
			continue
		}
		in := SessionInfo{JID: ss.jid.String(), IP: ss.ip.String(), Transport: "tcp", Available: ss.available.Load(),
			Priority: int(ss.priority.Load()), Carbons: ss.carbons.Load(), ConnectedFor: time.Since(ss.started).Round(time.Second).String()}
		if ss.ln.Load().ws != nil {
			in.Transport = "websocket"
		}
		ss.sm.mu.Lock()
		in.SM, in.Resumable, in.Unacked = ss.sm.enabled, ss.sm.id != "", len(ss.sm.unacked)
		switch {
		case ss.sm.parked:
			in.State = "waiting"
		case ss.csi.inactive:
			in.State = "inactive"
		default:
			in.State = "active"
		}
		ss.sm.mu.Unlock()
		out = append(out, in)
	}
	out = append(out, srv.relaySessions()...)
	sort.Slice(out, func(i, j int) bool { return out[i].JID < out[j].JID })
	return out
}

// KickSession ends one session (it cannot resume). It reports whether the
// session existed.
func (srv *Server) KickSession(full, reason string) bool {
	j, err := jid.Parse(full)
	if err != nil {
		return false
	}
	ss, ok := srv.Router.Table.Lookup(j).(*session)
	if !ok {
		return srv.kickRelay(j, reason)
	}
	ss.log.Info("session ended by an administrator", "reason", reason)
	ss.kick("policy-violation", reason)
	return true
}

// KickUser ends every session of a bare JID and revokes its FAST tokens.
func (srv *Server) KickUser(ctx context.Context, bare string) (int, error) {
	j, err := jid.Parse(bare)
	if err != nil || !j.IsBare() {
		return 0, err
	}
	n := srv.kickAccount(j, "policy-violation", "signed out by an administrator")
	if srv.FAST != nil {
		if err := srv.FAST.DeleteUser(ctx, j.String()); err != nil {
			return n, err
		}
	}
	return n, nil
}

// --- broadcast and message of the day ---

// Broadcast sends text to every session that is available, from the
// server's domain. It returns how many got it.
func (srv *Server) Broadcast(text string) int {
	n := 0
	for _, r := range srv.Router.Table.All() {
		ss, ok := r.(*session)
		if !ok || !ss.available.Load() {
			continue
		}
		if ss.Deliver(serverMessage(ss.jid, "Announcement", text)) {
			n++
		}
	}
	return n
}

func serverMessage(to jid.JID, subject, text string) *stanza.Stanza {
	e := xmlstream.NewElement(xmlstream.NSClient, "message", "from", to.Domain(), "to", to.String(), "type", "normal", "id", newID()[:16])
	if subject != "" {
		e.Add(xmlstream.NewElement(xmlstream.NSClient, "subject").AddText(subject))
	}
	return stanza.FromElement(e.Add(xmlstream.NewElement(xmlstream.NSClient, "body").AddText(text)))
}

// sendMOTD sends the message of the day to a session coming online, once
// per user per message: a phone that reconnects all day sees it once.
func (ss *session) sendMOTD() {
	srv := ss.srv
	motd := strings.TrimSpace(srv.Config.Load().MOTD)
	if motd == "" {
		return
	}
	h := sha256.Sum256([]byte(motd))
	sum := hex.EncodeToString(h[:8])
	user := ss.jid.Bare().String()
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	if seen, ok, err := srv.UserData.Get(ctx, user, motdKind, ""); err != nil || (ok && string(seen) == sum) {
		return
	}
	if err := srv.UserData.Put(ctx, user, motdKind, "", []byte(sum)); err != nil {
		return
	}
	ss.Deliver(serverMessage(ss.jid, "Message of the day", motd))
}
