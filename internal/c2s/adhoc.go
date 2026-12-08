package c2s

import (
	"slices"
	"strconv"
	"strings"
	"xmppd/internal/seclabel"

	"xmppd/internal/jid"
	"xmppd/internal/relay"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// Admin commands over XMPP: XEP-0050 ad-hoc commands carrying a few of the
// XEP-0133 service administration commands, for the accounts in
// server.admins. They are thin wrappers over what the admin console does,
// and are audited the same way.

const (
	nsCommands  = "http://jabber.org/protocol/commands"
	nsAdmin     = "http://jabber.org/protocol/admin"
	nsServerInf = "http://jabber.org/network/serverinfo"

	cmdAnnounce    = nsAdmin + "#announce"
	cmdOnlineNum   = nsAdmin + "#get-online-users-num"
	cmdOnlineList  = nsAdmin + "#get-online-users-list"
	cmdEndSessions = nsAdmin + "#end-user-session"
)

var adminCommands = [][2]string{
	{cmdAnnounce, "Send an announcement to everyone online"},
	{cmdOnlineNum, "Number of online users"},
	{cmdOnlineList, "List online users"},
	{cmdEndSessions, "End a user's sessions"},
}

// isAdmin reports whether j is listed in server.admins.
func (srv *Server) isAdmin(j jid.JID) bool {
	return slices.Contains(srv.Config.Load().Server.Admins, j.Bare().String())
}

// serverInfo adds the server's own disco#info extras: features and the
// XEP-0157 contact addresses.
func (srv *Server) serverInfo(q *xmlstream.Element) {
	for _, f := range []string{nsCommands, nsReporting} {
		q.Add(xmlstream.NewElement(nsDiscoInfo, "feature", "var", f))
	}
	if srv.Relay.Enabled() {
		q.Add(xmlstream.NewElement(nsDiscoInfo, "feature", "var", relay.NS))
	}
	if srv.labels().Enabled() {
		for _, f := range []string{seclabel.NS, seclabel.NSCatalog} {
			q.Add(xmlstream.NewElement(nsDiscoInfo, "feature", "var", f))
		}
	}
	if len(srv.Config.Load().External.Services) > 0 {
		q.Add(xmlstream.NewElement(nsDiscoInfo, "feature", "var", nsExtDisco))
	}
	c := srv.Config.Load().Server.Contacts
	x := xmlstream.NewElement(nsDataForms, "x", "type", "result").Add(
		xmlstream.NewElement(nsDataForms, "field", "var", "FORM_TYPE", "type", "hidden").Add(
			xmlstream.NewElement(nsDataForms, "value").AddText(nsServerInf)))
	any := false
	for _, f := range c.Fields() {
		addrs := f[1].([]string)
		if len(addrs) == 0 {
			continue
		}
		any = true
		fe := xmlstream.NewElement(nsDataForms, "field", "var", f[0].(string))
		for _, a := range addrs {
			fe.Add(xmlstream.NewElement(nsDataForms, "value").AddText(a))
		}
		x.Add(fe)
	}
	if any {
		q.Add(x)
	}
}

// commandItems lists the commands st's sender may run.
func (srv *Server) commandItems(st *stanza.Stanza) *xmlstream.Element {
	q := xmlstream.NewElement(nsDiscoItems, "query", "node", nsCommands)
	if srv.isAdmin(st.From) {
		for _, c := range adminCommands {
			q.Add(xmlstream.NewElement(nsDiscoItems, "item", "jid", st.To.String(), "node", c[0], "name", c[1]))
		}
	}
	return q
}

func formField(typ, v, label string, values ...string) *xmlstream.Element {
	f := xmlstream.NewElement(nsDataForms, "field", "var", v)
	if typ != "" {
		f.SetAttr("type", typ)
	}
	if label != "" {
		f.SetAttr("label", label)
	}
	for _, x := range values {
		f.Add(xmlstream.NewElement(nsDataForms, "value").AddText(x))
	}
	return f
}

func adminForm(typ, title string, fields ...xmlstream.Node) *xmlstream.Element {
	x := xmlstream.NewElement(nsDataForms, "x", "type", typ)
	if title != "" {
		x.Add(xmlstream.NewElement(nsDataForms, "title").AddText(title))
	}
	x.Add(formField("hidden", "FORM_TYPE", "", nsAdmin))
	return x.Add(fields...)
}

// submitted reads a submitted data form in a command.
func submitted(cmd *xmlstream.Element) (map[string][]string, bool) {
	x := cmd.Child(nsDataForms, "x")
	if x == nil || x.Attr("type") != "submit" {
		return nil, false
	}
	v := map[string][]string{}
	for _, f := range x.Elements() {
		if f.Local != "field" {
			continue
		}
		for _, val := range f.Elements() {
			if val.Local == "value" {
				v[f.Attr("var")] = append(v[f.Attr("var")], val.Text())
			}
		}
	}
	return v, true
}

// commandIQ executes an ad-hoc command.
func (srv *Server) commandIQ(st *stanza.Stanza, cmd *xmlstream.Element) {
	node := cmd.Attr("node")
	known := slices.ContainsFunc(adminCommands, func(c [2]string) bool { return c[0] == node })
	if st.Type != "set" || !known {
		srv.replyError(st, stanza.ItemNotFound)
		return
	}
	if !srv.isAdmin(st.From) {
		srv.replyError(st, stanza.Forbidden)
		return
	}
	sid := cmd.Attr("sessionid")
	if sid == "" {
		sid = newID()[:16]
	}
	reply := func(status string, children ...xmlstream.Node) {
		c := xmlstream.NewElement(nsCommands, "command", "node", node, "sessionid", sid, "status", status).Add(children...)
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, c))
	}
	note := func(typ, text string) *xmlstream.Element {
		return xmlstream.NewElement(nsCommands, "note", "type", typ).AddText(text)
	}
	if cmd.Attr("action") == "cancel" {
		reply("canceled")
		return
	}
	actor := st.From.Bare().String()
	switch node {
	case cmdOnlineNum:
		n := map[string]bool{}
		for _, s := range srv.Sessions() {
			n[strings.SplitN(s.JID, "/", 2)[0]] = true
		}
		reply("completed", adminForm("result", "", formField("", "onlineusersnum", "Online users", strconv.Itoa(len(n)))))
	case cmdOnlineList:
		var users []string
		for _, s := range srv.Sessions() {
			users = append(users, s.JID)
		}
		reply("completed", adminForm("result", "", formField("jid-multi", "onlineuserjids", "Online sessions", users...)))
	case cmdAnnounce:
		v, ok := submitted(cmd)
		if !ok {
			reply("executing", xmlstream.NewElement(nsCommands, "actions", "execute", "complete").Add(xmlstream.NewElement(nsCommands, "complete")),
				adminForm("form", "Send an announcement", formField("text-multi", "body", "Message")))
			return
		}
		text := strings.TrimSpace(strings.Join(v["body"], "\n"))
		if text == "" {
			srv.replyError(st, stanza.BadRequest)
			return
		}
		n := srv.Broadcast(text)
		srv.audit(actor, "xmpp.announce", "", map[string]any{"text": text, "recipients": n})
		reply("completed", note("info", "Sent to "+strconv.Itoa(n)+" sessions."))
	case cmdEndSessions:
		v, ok := submitted(cmd)
		if !ok {
			reply("executing", xmlstream.NewElement(nsCommands, "actions", "execute", "complete").Add(xmlstream.NewElement(nsCommands, "complete")),
				adminForm("form", "End a user's sessions", formField("jid-multi", "accountjids", "Accounts or sessions")))
			return
		}
		ended := 0
		for _, a := range v["accountjids"] {
			j, err := jid.Parse(strings.TrimSpace(a))
			if err != nil || !srv.servesDomain(j.Domain()) {
				continue
			}
			if j.IsBare() {
				ended += srv.kickAccount(j, "policy-violation", "signed out by an administrator")
			} else if srv.KickSession(j.String(), "ended by an administrator") {
				ended++
			}
			srv.audit(actor, "xmpp.end_session", j.String(), nil)
		}
		reply("completed", note("info", "Ended "+strconv.Itoa(ended)+" sessions."))
	}
}

func (srv *Server) audit(actor, action, target string, details map[string]any) {
	if srv.Audit != nil {
		srv.Audit(actor, action, target, details)
	}
}

func pick(c bool, a, b string) string {
	if c {
		return a
	}
	return b
}
