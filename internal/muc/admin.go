package muc

import (
	"sort"
	"strconv"
	"xmppd/internal/mam"

	"xmppd/internal/jid"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// --- room iqs: disco, owner and admin (XEP-0045 §6, §9, §10) ---

func (r *Room) iq(st *stanza.Stanza) {
	e, err := xmlstream.ParseElement(st.Raw, "jabber:client", nil)
	if err != nil || len(e.Elements()) == 0 {
		r.svc.reply(st, "bad-request", "")
		return
	}
	q := e.Elements()[0]
	if q.Space == mam.NS && r.svc.MAM != nil {
		r.archiveIQ(st, q)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.destroyed {
		r.svc.reply(st, "item-not-found", "")
		return
	}
	actor := r.aff(st.From.Bare())
	switch {
	case q.Space == nsDiscoInfo && st.Type == "get" && q.Attr("node") == "":
		r.svc.result(st, r.discoInfo())
	case q.Space == nsDiscoItem && st.Type == "get":
		r.svc.result(st, xmlstream.NewElement(nsDiscoItem, "query"))
	case q.Space == nsPing && st.Type == "get":
		r.svc.result(st, nil)
	case q.Space == NSOwner:
		if actor != AffOwner {
			r.svc.reply(st, "forbidden", "Only owners may do that")
			return
		}
		r.ownerIQ(st, q)
	case q.Space == NSAdmin:
		r.adminIQ(st, q)
	default:
		r.svc.reply(st, "service-unavailable", "")
	}
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func pick[T any](c bool, a, b T) T {
	if c {
		return a
	}
	return b
}

func (r *Room) discoInfo() *xmlstream.Element {
	name := r.cfg.Name
	if name == "" {
		name = r.jid.Local()
	}
	q := xmlstream.NewElement(nsDiscoInfo, "query").Add(
		xmlstream.NewElement(nsDiscoInfo, "identity", "category", "conference", "type", "text", "name", name),
		feature(NS), feature(nsOccupant), feature(nsSelfPing),
		feature(pick(r.cfg.Public, "muc_public", "muc_hidden")),
		feature(pick(r.cfg.Persistent, "muc_persistent", "muc_temporary")),
		feature(pick(r.cfg.MembersOnly, "muc_membersonly", "muc_open")),
		feature(pick(r.cfg.Moderated, "muc_moderated", "muc_unmoderated")),
		feature(pick(r.cfg.WhoIs == "anyone", "muc_nonanonymous", "muc_semianonymous")),
		feature(pick(r.cfg.Password != "", "muc_passwordprotected", "muc_unsecured")),
	)
	if r.svc.MAM != nil {
		for _, f := range append([]string{mam.NSSID}, mam.Features...) {
			q.Add(feature(f))
		}
	}
	f := newForm("result", nsRoomInfo)
	f.field("muc#roominfo_description", "", "Description", r.cfg.Description)
	f.field("muc#roominfo_occupants", "", "Occupants", strconv.Itoa(len(r.occupants)))
	f.field("muc#roominfo_subject", "", "Subject", r.subject)
	f.field("muc#roomconfig_roomname", "", "Name", r.cfg.Name)
	f.field("muc#roominfo_changesubject", "boolean", "Occupants may change the subject", boolStr(r.cfg.ChangeSubject))
	return q.Add(f.x)
}

// --- data forms ---

type form struct{ x *xmlstream.Element }

func newForm(typ, formType string) *form {
	f := &form{x: xmlstream.NewElement(nsData, "x", "type", typ)}
	f.x.Add(xmlstream.NewElement(nsData, "field", "var", "FORM_TYPE", "type", "hidden").Add(xmlstream.NewElement(nsData, "value").AddText(formType)))
	return f
}

func (f *form) field(v, typ, label, value string, options ...string) {
	e := xmlstream.NewElement(nsData, "field", "var", v, "label", label)
	if typ != "" {
		e.SetAttr("type", typ)
	}
	e.Add(xmlstream.NewElement(nsData, "value").AddText(value))
	for i := 0; i+1 < len(options); i += 2 {
		e.Add(xmlstream.NewElement(nsData, "option", "label", options[i+1]).Add(xmlstream.NewElement(nsData, "value").AddText(options[i])))
	}
	f.x.Add(e)
}

func formValues(x *xmlstream.Element) map[string]string {
	out := map[string]string{}
	if x == nil {
		return out
	}
	for _, f := range x.Elements() {
		if f.Local == "field" {
			if v := f.Child(nsData, "value"); v != nil {
				out[f.Attr("var")] = v.Text()
			} else {
				out[f.Attr("var")] = ""
			}
		}
	}
	return out
}

func truthy(s string) bool { return s == "1" || s == "true" }

func (r *Room) configForm() *xmlstream.Element {
	f := newForm("form", nsRoomCfg)
	c := r.cfg
	f.field("muc#roomconfig_roomname", "text-single", "Name", c.Name)
	f.field("muc#roomconfig_roomdesc", "text-single", "Description", c.Description)
	f.field("muc#roomconfig_persistentroom", "boolean", "Keep the room when everyone leaves", boolStr(c.Persistent))
	f.field("muc#roomconfig_publicroom", "boolean", "List the room in the directory", boolStr(c.Public))
	f.field("muc#roomconfig_membersonly", "boolean", "Members only", boolStr(c.MembersOnly))
	f.field("muc#roomconfig_moderatedroom", "boolean", "Only participants with voice may speak", boolStr(c.Moderated))
	f.field("muc#roomconfig_passwordprotectedroom", "boolean", "Require a password", boolStr(c.Password != ""))
	f.field("muc#roomconfig_roomsecret", "text-private", "Password", c.Password)
	f.field("muc#roomconfig_whois", "list-single", "Who may see real addresses", c.WhoIs, "moderators", "Moderators", "anyone", "Anyone")
	f.field("muc#roomconfig_maxusers", "text-single", "Maximum occupants", strconv.Itoa(c.MaxOccupants))
	f.field("muc#roomconfig_allowinvites", "boolean", "Occupants may invite others", boolStr(c.AllowInvites))
	f.field("muc#roomconfig_changesubject", "boolean", "Occupants may change the subject", boolStr(c.ChangeSubject))
	f.field("muc#roomconfig_allowpm", "list-single", "Who may send private messages", c.AllowPM,
		"anyone", "Anyone", "participants", "Participants", "moderators", "Moderators", "none", "Nobody")
	f.field("muc#maxhistoryfetch", "text-single", "Messages of history sent on join", strconv.Itoa(c.HistoryLength))
	return f.x
}

// applyConfig updates c from a submitted form; it reports a bad value.
func applyConfig(c *Config, v map[string]string, maxHistory int) bool {
	set := func(key string, dst *bool) {
		if s, ok := v[key]; ok {
			*dst = truthy(s)
		}
	}
	if s, ok := v["muc#roomconfig_roomname"]; ok {
		c.Name = s
	}
	if s, ok := v["muc#roomconfig_roomdesc"]; ok {
		c.Description = s
	}
	set("muc#roomconfig_persistentroom", &c.Persistent)
	set("muc#roomconfig_publicroom", &c.Public)
	set("muc#roomconfig_membersonly", &c.MembersOnly)
	set("muc#roomconfig_moderatedroom", &c.Moderated)
	set("muc#roomconfig_allowinvites", &c.AllowInvites)
	set("muc#roomconfig_changesubject", &c.ChangeSubject)
	if s, ok := v["muc#roomconfig_roomsecret"]; ok {
		c.Password = s
	}
	if s, ok := v["muc#roomconfig_passwordprotectedroom"]; ok && !truthy(s) {
		c.Password = ""
	}
	if s, ok := v["muc#roomconfig_whois"]; ok {
		if s != "moderators" && s != "anyone" {
			return false
		}
		c.WhoIs = s
	}
	if s, ok := v["muc#roomconfig_allowpm"]; ok {
		switch s {
		case "anyone", "participants", "moderators", "none":
			c.AllowPM = s
		default:
			return false
		}
	}
	if s, ok := v["muc#roomconfig_maxusers"]; ok && s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return false
		}
		c.MaxOccupants = n
	}
	if s, ok := v["muc#maxhistoryfetch"]; ok && s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return false
		}
		c.HistoryLength = min(n, maxHistory)
	}
	return true
}

func (r *Room) ownerIQ(st *stanza.Stanza, q *xmlstream.Element) {
	if st.Type == "get" {
		r.svc.result(st, xmlstream.NewElement(NSOwner, "query").Add(r.configForm()))
		return
	}
	if d := q.Child(NSOwner, "destroy"); d != nil {
		reason := ""
		if rs := d.Child(NSOwner, "reason"); rs != nil {
			reason = rs.Text()
		}
		r.destroy(d.Attr("jid"), reason)
		r.svc.result(st, nil)
		return
	}
	x := q.Child(nsData, "x")
	if x == nil || x.Attr("type") == "cancel" {
		r.svc.result(st, nil)
		return
	}
	next := r.cfg
	if !applyConfig(&next, formValues(x), r.svc.Config.Load().MUC.HistoryLength) {
		r.svc.reply(st, "not-acceptable", "Invalid configuration value")
		return
	}
	r.reconfigure(next)
	r.svc.result(st, nil)
}

// reconfigure applies a new configuration, telling occupants what changed
// and removing those a new members-only setting excludes.
func (r *Room) reconfigure(next Config) {
	prev := r.cfg
	r.cfg = next
	if len(r.history) > next.HistoryLength {
		r.history = r.history[len(r.history)-next.HistoryLength:]
	}
	var codes []int
	if prev.WhoIs != next.WhoIs {
		codes = append(codes, pick(next.WhoIs == "anyone", 172, 173))
	}
	if prev.MembersOnly != next.MembersOnly || prev.Public != next.Public || prev.Persistent != next.Persistent || prev.Moderated != next.Moderated {
		codes = append(codes, 104)
	}
	r.save()
	if len(codes) > 0 {
		x := xmlstream.NewElement(NSUser, "x")
		for _, c := range codes {
			x.Add(xmlstream.NewElement(NSUser, "status", "code", strconv.Itoa(c)))
		}
		r.broadcast(stanza.FromElement(xmlstream.NewElement("jabber:client", "message", "from", r.jid.String(), "type", "groupchat", "id", randomID()).Add(x)))
	}
	if next.MembersOnly && !prev.MembersOnly {
		for _, o := range r.occupantsList() {
			if affRank(r.aff(o.Real)) < affRank(AffMember) {
				r.remove(o, presOpts{typ: "unavailable", codes: []int{322}})
			}
		}
	}
	if next.Moderated != prev.Moderated {
		for _, o := range r.occupants {
			if want := r.defaultRole(r.aff(o.Real)); r.aff(o.Real) == AffNone && o.Role != RoleModerator && o.Role != want {
				o.Role = want
				r.broadcastPresence(o, presOpts{})
			}
		}
	}
	if !next.Persistent && len(r.occupants) == 0 {
		r.maybeClose()
	}
}

func (r *Room) occupantsList() []*Occupant {
	out := make([]*Occupant, 0, len(r.occupants))
	for _, o := range r.occupants {
		out = append(out, o)
	}
	return out
}

// destroy removes the room, telling everyone (§10.9).
func (r *Room) destroy(alternate, reason string) {
	d := xmlstream.NewElement(NSUser, "destroy")
	if alternate != "" {
		d.SetAttr("jid", alternate)
	}
	if reason != "" {
		d.Add(xmlstream.NewElement(NSUser, "reason").AddText(reason))
	}
	for _, o := range r.occupantsList() {
		r.sendTo(o, r.presenceOf(o, o, presOpts{typ: "unavailable", destroy: d}))
	}
	r.occupants, r.byReal = map[string]*Occupant{}, map[string]*Occupant{}
	r.destroyed = true
	r.save() // deletes it
	r.svc.forget(r)
}

func (r *Room) adminIQ(st *stanza.Stanza, q *xmlstream.Element) {
	actorAff := r.aff(st.From.Bare())
	actor := r.byReal[st.From.String()]
	actorRole := RoleNone
	if actor != nil {
		actorRole = actor.Role
	}
	items := q.Elements()
	if len(items) == 0 {
		r.svc.reply(st, "bad-request", "")
		return
	}
	if st.Type == "get" {
		it := items[0]
		out := xmlstream.NewElement(NSAdmin, "query")
		if a := it.Attr("affiliation"); a != "" {
			if affRank(actorAff) < affRank(AffAdmin) && !(a == AffMember && actorRole == RoleModerator) {
				r.svc.reply(st, "forbidden", "")
				return
			}
			for j, aff := range r.affs {
				if aff == a {
					out.Add(xmlstream.NewElement(NSAdmin, "item", "affiliation", aff, "jid", j))
				}
			}
		} else if role := it.Attr("role"); role != "" {
			if actorRole != RoleModerator {
				r.svc.reply(st, "forbidden", "")
				return
			}
			for _, o := range r.occupants {
				if o.Role == role {
					out.Add(xmlstream.NewElement(NSAdmin, "item", "nick", o.Nick, "role", o.Role, "affiliation", r.aff(o.Real), "jid", o.Real.String()))
				}
			}
		} else {
			r.svc.reply(st, "bad-request", "")
			return
		}
		r.svc.result(st, out)
		return
	}
	// set: check every item first, then apply them all.
	type change struct {
		target *Occupant
		bare   jid.JID
		role   string
		aff    string
		reason string
	}
	var changes []change
	affs := map[string]string{}
	for k, v := range r.affs {
		affs[k] = v
	}
	for _, it := range items {
		c := change{role: it.Attr("role"), aff: it.Attr("affiliation")}
		if rs := it.Child(NSAdmin, "reason"); rs != nil {
			c.reason = rs.Text()
		}
		switch {
		case c.role != "" && it.Attr("nick") != "":
			c.target = r.occupants[it.Attr("nick")]
			if c.target == nil {
				r.svc.reply(st, "item-not-found", "No such occupant")
				return
			}
			targetAff := r.aff(c.target.Real)
			switch c.role {
			case RoleNone, RoleVisitor, RoleParticipant:
				if actorRole != RoleModerator || affRank(targetAff) >= affRank(AffAdmin) {
					r.svc.reply(st, "not-allowed", "You cannot change this occupant's role")
					return
				}
			case RoleModerator:
				if affRank(actorAff) < affRank(AffAdmin) {
					r.svc.reply(st, "not-allowed", "Only admins may make moderators")
					return
				}
			default:
				r.svc.reply(st, "bad-request", "")
				return
			}
		case c.aff != "" && it.Attr("jid") != "":
			j, err := jid.Parse(it.Attr("jid"))
			if err != nil {
				r.svc.reply(st, "jid-malformed", "")
				return
			}
			c.bare = j.Bare()
			cur := affs[c.bare.String()]
			if cur == "" {
				cur = AffNone
			}
			switch c.aff {
			case AffOwner, AffAdmin:
				if actorAff != AffOwner {
					r.svc.reply(st, "not-allowed", "Only owners may grant admin or owner")
					return
				}
			case AffMember, AffNone, AffOutcast:
				if affRank(actorAff) < affRank(AffAdmin) || (affRank(cur) >= affRank(AffAdmin) && actorAff != AffOwner) {
					r.svc.reply(st, "not-allowed", "You cannot change this affiliation")
					return
				}
			default:
				r.svc.reply(st, "bad-request", "")
				return
			}
			if c.aff == AffNone {
				delete(affs, c.bare.String())
			} else {
				affs[c.bare.String()] = c.aff
			}
		default:
			r.svc.reply(st, "bad-request", "")
			return
		}
		changes = append(changes, c)
	}
	owners := 0
	for _, a := range affs {
		if a == AffOwner {
			owners++
		}
	}
	if owners == 0 {
		r.svc.reply(st, "conflict", "A room needs at least one owner")
		return
	}
	r.affs = affs
	actorNick := ""
	if actor != nil {
		actorNick = actor.Nick
	}
	affChanged := false
	for _, c := range changes {
		if c.target != nil {
			if r.occupants[c.target.Nick] != c.target {
				continue // removed by an earlier item
			}
			if c.role == RoleNone {
				r.remove(c.target, presOpts{typ: "unavailable", codes: []int{307}, actor: actorNick, reason: c.reason})
				continue
			}
			c.target.Role = c.role
			r.broadcastPresence(c.target, presOpts{actor: actorNick, reason: c.reason})
			continue
		}
		affChanged = true
		for _, o := range r.occupantsList() {
			if !o.Real.Equal(c.bare) {
				continue
			}
			switch {
			case c.aff == AffOutcast:
				r.remove(o, presOpts{typ: "unavailable", codes: []int{301}, actor: actorNick, reason: c.reason})
			case r.cfg.MembersOnly && c.aff == AffNone:
				r.remove(o, presOpts{typ: "unavailable", codes: []int{321}, actor: actorNick, reason: c.reason})
			default:
				o.Role = r.defaultRole(c.aff)
				r.broadcastPresence(o, presOpts{actor: actorNick, reason: c.reason})
			}
		}
	}
	if affChanged {
		r.save()
	}
	r.svc.result(st, nil)
}

// --- for the admin API ---

// Info summarises a room.
type Info struct {
	JID       string     `json:"jid"`
	Config    Config     `json:"config"`
	Subject   string     `json:"subject"`
	Created   string     `json:"created"`
	Occupants []Occupied `json:"occupants"`
	Owners    []string   `json:"owners"`
	Members   int        `json:"members"`
	Banned    int        `json:"banned"`
	// HasPassword is set when joining needs a password; the password itself is never shown.
	HasPassword bool `json:"has_password"`
}

// Occupied is an occupant as the admin API shows it.
type Occupied struct {
	Nick        string `json:"nick"`
	JID         string `json:"jid"`
	Role        string `json:"role"`
	Affiliation string `json:"affiliation"`
	Sessions    int    `json:"sessions"`
}

// Info returns a snapshot of the room.
func (r *Room) Info() Info {
	r.mu.Lock()
	defer r.mu.Unlock()
	cfg := r.cfg
	cfg.Password = "" // never shown
	in := Info{JID: r.jid.String(), Config: cfg, Subject: r.subject, Created: r.created.Format("2006-01-02T15:04:05Z07:00"),
		Occupants: []Occupied{}, Owners: []string{}, HasPassword: r.cfg.Password != ""}
	for _, o := range r.occupants {
		in.Occupants = append(in.Occupants, Occupied{Nick: o.Nick, JID: o.Real.String(), Role: o.Role, Affiliation: r.aff(o.Real), Sessions: len(o.Sessions)})
	}
	for j, a := range r.affs {
		switch a {
		case AffOwner:
			in.Owners = append(in.Owners, j)
		case AffMember, AffAdmin:
			in.Members++
		case AffOutcast:
			in.Banned++
		}
	}
	return in
}

// Destroy destroys the room on an administrator's behalf.
func (r *Room) Destroy(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.destroyed {
		r.destroy("", reason)
	}
}

// Kick removes an occupant on an administrator's behalf.
func (r *Room) Kick(nick, reason string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	o := r.occupants[nick]
	if o == nil {
		return false
	}
	r.remove(o, presOpts{typ: "unavailable", codes: []int{307}, reason: reason})
	return true
}

// JID returns the room's address.
func (r *Room) JID() string { return r.jid.String() }

// Hosts returns the service's address for each served domain.
func (s *Service) Hosts() []string {
	cfg := s.Config.Load()
	out := make([]string, 0, len(cfg.Server.Domains))
	for _, d := range cfg.Server.Domains {
		out = append(out, cfg.MUC.Host(d))
	}
	return out
}

// RoomInfos summarises every room, sorted by JID.
func (s *Service) RoomInfos() []Info {
	rooms := s.Rooms()
	out := make([]Info, 0, len(rooms))
	for _, r := range rooms {
		in := r.Info()
		sort.Slice(in.Occupants, func(i, j int) bool { return in.Occupants[i].Nick < in.Occupants[j].Nick })
		sort.Strings(in.Owners)
		out = append(out, in)
	}
	return out
}

// RoomInfo summarises one room.
func (s *Service) RoomInfo(roomJID string) (Info, bool) {
	r := s.Room(roomJID)
	if r == nil {
		return Info{}, false
	}
	in := r.Info()
	sort.Slice(in.Occupants, func(i, j int) bool { return in.Occupants[i].Nick < in.Occupants[j].Nick })
	sort.Strings(in.Owners)
	return in, true
}

// DestroyRoom destroys a room on an administrator's behalf.
func (s *Service) DestroyRoom(roomJID, reason string) bool {
	r := s.Room(roomJID)
	if r == nil {
		return false
	}
	r.Destroy(reason)
	return true
}

// KickOccupant removes an occupant on an administrator's behalf.
func (s *Service) KickOccupant(roomJID, nick, reason string) bool {
	r := s.Room(roomJID)
	return r != nil && r.Kick(nick, reason)
}
