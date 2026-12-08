package c2s

import (
	"context"

	"xmppd/internal/jid"
	"xmppd/internal/seclabel"
	"xmppd/internal/stanza"
)

// labels returns the security label policy over the current configuration
// and directory.
func (srv *Server) labels() *seclabel.Policy {
	return &seclabel.Policy{Config: srv.Config, Directory: srv.Directory, IsLocal: srv.servesDomain}
}

// internalHost reports whether domain is a service of this server that
// applies labels itself (group chat) or holds no content (upload).
func (srv *Server) internalHost(domain string) bool {
	return (srv.MUC != nil && srv.MUC.IsHost(domain)) || srv.uploadHost(domain)
}

// labelOutgoing checks a message a user sends and returns it with its
// canonical label, or ok false after refusing it.
func (ss *session) labelOutgoing(st *stanza.Stanza) (*stanza.Stanza, bool) {
	p := ss.srv.labels()
	out, rank, err := p.Normalise(st)
	switch {
	case err != nil:
		ss.replyText(st, stanza.PolicyViolation, "Security label refused: "+err.Error())
		return nil, false
	case !p.Cleared(ss.jid.Bare(), rank):
		ss.replyText(st, stanza.PolicyViolation, "You are not cleared to send "+p.Marking(rank)+" information")
		ss.srv.Log.Warn("security label refused", "user", ss.jid.Bare().String(), "marking", p.Marking(rank), "reason", "sender not cleared")
		return nil, false
	}
	if rank >= 0 && ss.srv.Upload != nil {
		// A link to a file marked higher than the message would carry the
		// file to people cleared only for the message's marking.
		ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
		defer cancel()
		for _, id := range ss.srv.Upload.FileIDs(st.Raw) {
			f, ok, err := ss.srv.Upload.Meta.Get(ctx, id)
			if err != nil || !ok {
				continue
			}
			if fr := p.IDRank(f.Label); fr > rank {
				m := p.Marking(fr)
				if m == "" {
					m = "with a marking no longer in use"
				}
				ss.replyText(st, stanza.PolicyViolation, "The attachment is marked "+m+": mark the message at least as high")
				return nil, false
			}
		}
	}
	return out, true
}

// DownloadProtected reports whether downloads of a file marked label need
// a ticket (upload.Service.Protected).
func (srv *Server) DownloadProtected(label string) bool {
	return label != "" && srv.labels().ProtectDownloads()
}

// labelCheck is the router's Check: the sender (unless it is this server's
// own group chat, which checks for itself) and the recipient must both be
// cleared for the message's highest marking.
func (srv *Server) labelCheck(st *stanza.Stanza) (bool, string) {
	p := srv.labels()
	if !p.Enabled() || st.Type == "error" {
		return true, ""
	}
	rank, err := p.Rank(st)
	if err != nil {
		return false, "Security label refused: " + err.Error()
	}
	if rank < 0 {
		return true, ""
	}
	from := st.From.Bare()
	fromService := srv.internalHost(from.Domain())
	if !from.IsZero() && from.Local() != "" && !fromService && !p.Cleared(from, rank) {
		srv.Log.Warn("security label refused", "from", from.String(), "marking", p.Marking(rank), "reason", "sender not cleared")
		return false, p.Marking(rank) + " information is not accepted from this sender"
	}
	to := st.To.Bare()
	if to.Local() == "" || srv.internalHost(to.Domain()) {
		return true, ""
	}
	if !p.Cleared(to, rank) {
		srv.Log.Info("security label withheld", "to", to.String(), "marking", p.Marking(rank))
		if fromService {
			return false, "" // a room occupant without the clearance: withheld silently
		}
		return false, p.RefusalText(rank)
	}
	return true, ""
}

// labelCleared reports whether user may still receive a stored message
// (offline delivery after a clearance change).
func (srv *Server) labelCleared(user jid.JID, raw []byte) bool {
	p := srv.labels()
	rank, err := p.RankRaw(raw)
	return err == nil && p.Cleared(user, rank)
}

// replyText is reply with an explanation.
func (ss *session) replyText(st *stanza.Stanza, cond, text string) {
	from := st.To
	if from.IsZero() {
		from = jid.MustParse(ss.domain)
	}
	if e := st.ErrorReply(from, stanza.ErrorType(cond), cond, text); e != nil {
		e.To = ss.jid
		ss.Deliver(e)
	}
}
