package muc

import (
	"crypto/subtle"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"xmppd/internal/jid"
	"xmppd/internal/mam"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

type xmlAttr = xml.Attr

// Affiliations and roles (XEP-0045 §5).
const (
	AffOwner   = "owner"
	AffAdmin   = "admin"
	AffMember  = "member"
	AffNone    = "none"
	AffOutcast = "outcast"

	RoleModerator   = "moderator"
	RoleParticipant = "participant"
	RoleVisitor     = "visitor"
	RoleNone        = "none"
)

func affRank(a string) int {
	switch a {
	case AffOwner:
		return 4
	case AffAdmin:
		return 3
	case AffMember:
		return 2
	case AffNone:
		return 1
	}
	return 0
}

// Occupant is one nickname in a room. One user may be in it with several
// sessions under the same nickname.
type Occupant struct {
	Nick     string
	Real     jid.JID            // bare
	Sessions map[string]jid.JID // full JIDs
	Role     string
	id       string
	extra    []byte // the client's presence children (show, status, caps), serialised
}

type historyItem struct {
	st *stanza.Stanza // without 'to', with its <delay/>
	at time.Time
}

// Room is one room. All fields are guarded by mu.
type Room struct {
	svc       *Service
	jid       jid.JID
	mu        sync.Mutex
	cfg       Config
	affs      map[string]string // bare JID -> affiliation (none is absent)
	subject   string
	subjectBy string
	secret    []byte
	created   time.Time
	occupants map[string]*Occupant // by nick
	byReal    map[string]*Occupant // by full JID
	history   []historyItem
	destroyed bool
	// pwFails counts wrong room passwords per bare JID (ASVS C1).
	pwFails map[string]pwFail
}

func newRoom(s *Service, j jid.JID, cfg Config, secret []byte) *Room {
	return &Room{svc: s, jid: j, cfg: cfg, affs: map[string]string{}, secret: secret, created: time.Now().UTC(),
		occupants: map[string]*Occupant{}, byReal: map[string]*Occupant{}}
}

func restore(s *Service, j jid.JID, st Stored) *Room {
	r := newRoom(s, j, st.Config, st.Secret)
	if st.Affiliations != nil {
		r.affs = st.Affiliations
	}
	r.subject, r.subjectBy, r.created = st.Subject, st.SubjectFrom, st.Created
	return r
}

// --- state helpers (mu held) ---

func (r *Room) aff(bare jid.JID) string {
	if a, ok := r.affs[bare.String()]; ok {
		return a
	}
	return AffNone
}

func (r *Room) defaultRole(aff string) string {
	switch aff {
	case AffOwner, AffAdmin:
		return RoleModerator
	case AffMember:
		return RoleParticipant
	case AffNone:
		if r.cfg.Moderated {
			return RoleVisitor
		}
		return RoleParticipant
	}
	return RoleNone
}

func (r *Room) occupantID(bare jid.JID) string {
	h := sha256.New()
	h.Write(r.secret)
	h.Write([]byte(bare.String()))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)[:16])
}

func (r *Room) nickJID(nick string) jid.JID {
	j, _ := jid.New(r.jid.Local(), r.jid.Domain(), nick)
	return j
}

func (r *Room) maxOccupants() int {
	n := r.svc.Config.Load().MUC.MaxOccupants
	if r.cfg.MaxOccupants > 0 && (n <= 0 || r.cfg.MaxOccupants < n) {
		n = r.cfg.MaxOccupants
	}
	return n
}

// save writes a persistent room through to the store.
func (r *Room) save() {
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	var err error
	if r.cfg.Persistent && !r.destroyed {
		err = r.svc.Store.Save(ctx, Stored{JID: r.jid.String(), Config: r.cfg, Affiliations: maps.Clone(r.affs),
			Subject: r.subject, SubjectFrom: r.subjectBy, Secret: r.secret, Created: r.created})
	} else {
		err = r.svc.Store.Delete(ctx, r.jid.String())
	}
	if err != nil {
		r.svc.Log.Error("room save", "room", r.jid.String(), "err", err)
	}
}

// sees reports whether recipient o may see real JIDs.
func (r *Room) sees(o *Occupant) bool {
	return r.cfg.WhoIs == "anyone" || o.Role == RoleModerator
}

// --- presence building ---

type presOpts struct {
	typ    string
	codes  []int
	nick   string // new nick, for 303
	actor  string // nick of whoever acted
	reason string
	// destroy, when non-nil, carries the destroy element.
	destroy *xmlstream.Element
}

// presenceOf builds o's presence as seen by viewer, without 'to'.
func (r *Room) presenceOf(o *Occupant, viewer *Occupant, p presOpts) *stanza.Stanza {
	e := xmlstream.NewElement("jabber:client", "presence", "from", r.nickJID(o.Nick).String())
	if p.typ != "" {
		e.SetAttr("type", p.typ)
	}
	if p.typ == "" && len(o.extra) > 0 {
		if wrapper, err := xmlstream.ParseElement(o.extra, "jabber:client", nil); err == nil {
			e.Children = append(e.Children, wrapper.Children...)
		}
	}
	x := xmlstream.NewElement(NSUser, "x")
	if p.destroy != nil {
		x.Add(xmlstream.NewElement(NSUser, "item", "affiliation", AffNone, "role", RoleNone))
		x.Add(p.destroy)
	} else {
		item := xmlstream.NewElement(NSUser, "item", "affiliation", r.aff(o.Real), "role", o.Role)
		if p.typ == "unavailable" {
			item.SetAttr("role", RoleNone)
		}
		if viewer != nil && r.sees(viewer) || viewer == o {
			item.SetAttr("jid", o.Real.String())
		}
		if p.nick != "" {
			item.SetAttr("nick", p.nick)
		}
		if p.actor != "" {
			item.Add(xmlstream.NewElement(NSUser, "actor", "nick", p.actor))
		}
		if p.reason != "" {
			item.Add(xmlstream.NewElement(NSUser, "reason").AddText(p.reason))
		}
		x.Add(item)
	}
	codes := slices.Clone(p.codes)
	if viewer == o {
		codes = append(codes, 110)
		if r.cfg.WhoIs == "anyone" && p.typ == "" {
			codes = append(codes, 100)
		}
	}
	slices.Sort(codes)
	for _, c := range slices.Compact(codes) {
		x.Add(xmlstream.NewElement(NSUser, "status", "code", strconv.Itoa(c)))
	}
	e.Add(x)
	e.Add(xmlstream.NewElement(nsOccupant, "occupant-id", "id", o.id))
	return stanza.FromElement(e)
}

func (r *Room) sendTo(o *Occupant, st *stanza.Stanza) {
	for _, full := range o.Sessions {
		r.svc.Router.Route(stanza.WithTo(st, full))
	}
}

// broadcastPresence sends o's presence to everyone, each viewer getting
// the variant (real JID or not, self codes) that applies to it.
func (r *Room) broadcastPresence(o *Occupant, p presOpts) {
	var withJID, without *stanza.Stanza
	for _, v := range r.occupants {
		if v == o {
			continue
		}
		var st *stanza.Stanza
		if r.sees(v) {
			if withJID == nil {
				withJID = r.presenceOf(o, v, p)
			}
			st = withJID
		} else {
			if without == nil {
				without = r.presenceOf(o, v, p)
			}
			st = without
		}
		r.sendTo(v, st)
	}
	if r.occupants[o.Nick] == o || p.typ == "unavailable" {
		r.sendTo(o, r.presenceOf(o, o, p))
	}
}

// broadcast sends a message (without 'to') to every occupant session.
func (r *Room) broadcast(st *stanza.Stanza) {
	for _, o := range r.occupants {
		r.sendTo(o, st)
	}
}

// clientExtra keeps the presence children worth relaying: everything but
// the MUC join element and any occupant-id the client tried to set.
func clientExtra(e *xmlstream.Element) []byte {
	w := xmlstream.NewElement("jabber:client", "x")
	for _, c := range e.Elements() {
		if c.Space == NS || c.Space == NSUser || c.Space == nsOccupant {
			continue
		}
		w.Add(c)
	}
	if len(w.Children) == 0 {
		return nil
	}
	return w.Append(nil, "")
}

// --- presence from users ---

func (r *Room) presence(st *stanza.Stanza, created bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.destroyed {
		r.svc.reply(st, "item-not-found", "")
		return
	}
	nick := st.To.Resource()
	from := st.From
	cur := r.byReal[from.String()]
	switch st.Type {
	case "unavailable":
		if cur != nil {
			r.leave(cur, from, presOpts{typ: "unavailable"})
		}
		return
	case "error":
		// The user's server says the session is gone (RFC 6121 §8.5.3.2.1).
		if cur != nil {
			r.leave(cur, from, presOpts{typ: "unavailable", codes: []int{333}})
		}
		return
	case "":
	default:
		return
	}
	e, err := xmlstream.ParseElement(st.Raw, "jabber:client", nil)
	if err != nil {
		return
	}
	if cur != nil {
		if cur.Nick == nick { // a presence update
			cur.extra = clientExtra(e)
			r.broadcastPresence(cur, presOpts{})
			return
		}
		r.changeNick(cur, from, nick, e, st)
		return
	}
	r.join(st, e, nick, created)
}

func (r *Room) join(st *stanza.Stanza, e *xmlstream.Element, nick string, created bool) {
	from := st.From
	bare := from.Bare()
	if created {
		r.affs[bare.String()] = AffOwner
	}
	aff := r.aff(bare)
	other := r.occupants[nick]
	var pw string
	var hist *xmlstream.Element
	if x := e.Child(NS, "x"); x != nil {
		if p := x.Child(NS, "password"); p != nil {
			pw = p.Text()
		}
		hist = x.Child(NS, "history")
	}
	switch {
	case aff == AffOutcast:
		r.svc.reply(st, "forbidden", "You are banned from this room")
		return
	case other != nil && !other.Real.Equal(bare):
		r.svc.reply(st, "conflict", "That nickname is in use")
		return
	case r.cfg.MembersOnly && affRank(aff) < affRank(AffMember):
		r.svc.reply(st, "registration-required", "This room is for members only")
		return
	case r.cfg.Password != "" && affRank(aff) < affRank(AffAdmin) && !r.checkPassword(bare.String(), pw, time.Now()):
		r.svc.reply(st, "not-authorized", "A password is required")
		return
	case other == nil && affRank(aff) < affRank(AffAdmin) && r.maxOccupants() > 0 && len(r.occupants) >= r.maxOccupants():
		r.svc.reply(st, "service-unavailable", "The room is full")
		return
	}
	o := other
	if o == nil {
		o = &Occupant{Nick: nick, Real: bare, Sessions: map[string]jid.JID{}, Role: r.defaultRole(aff), id: r.occupantID(bare)}
	}
	o.Sessions[from.String()] = from
	o.extra = clientExtra(e)
	r.byReal[from.String()] = o

	// The newcomer first learns who is here (XEP-0045 §7.2.3)...
	for _, v := range r.occupants {
		if v != o {
			r.svc.Router.Route(stanza.WithTo(r.presenceOf(v, o, presOpts{}), from))
		}
	}
	codes := []int(nil)
	if created {
		codes = append(codes, 201)
		if r.cfg.Persistent {
			r.save()
		}
	}
	if other == nil {
		r.occupants[nick] = o
		// ...then everyone, the newcomer included, learns of the newcomer.
		r.broadcastPresence(o, presOpts{codes: codes})
	} else {
		// Another session of someone already here: only that session hears.
		r.svc.Router.Route(stanza.WithTo(r.presenceOf(o, o, presOpts{codes: codes}), from))
	}
	r.sendHistory(from, hist)
	// The subject always comes last; it tells the client the join is complete.
	subj := xmlstream.NewElement("jabber:client", "message", "type", "groupchat", "id", randomID())
	if r.subjectBy != "" {
		subj.SetAttr("from", r.nickJID(r.subjectBy).String())
	} else {
		subj.SetAttr("from", r.jid.String())
	}
	subj.Add(xmlstream.NewElement("jabber:client", "subject").AddText(r.subject))
	r.svc.Router.Route(stanza.WithTo(stanza.FromElement(subj), from))
}

func (r *Room) sendHistory(to jid.JID, req *xmlstream.Element) {
	items := r.history
	if req != nil {
		if v, err := strconv.Atoi(req.Attr("maxstanzas")); err == nil && v >= 0 && v < len(items) {
			items = items[len(items)-v:]
		}
		if v, err := strconv.Atoi(req.Attr("maxchars")); err == nil && v == 0 {
			items = nil
		}
		var since time.Time
		if v, err := strconv.Atoi(req.Attr("seconds")); err == nil && v >= 0 {
			since = time.Now().Add(-time.Duration(v) * time.Second)
		}
		if t, err := time.Parse(time.RFC3339, req.Attr("since")); err == nil && t.After(since) {
			since = t
		}
		if !since.IsZero() {
			i := 0
			for i < len(items) && items[i].at.Before(since) {
				i++
			}
			items = items[i:]
		}
	}
	for _, h := range items {
		r.svc.Router.Route(stanza.WithTo(h.st, to))
	}
}

// leave removes one session of o (or all of them with all=true).
func (r *Room) leave(o *Occupant, session jid.JID, p presOpts) {
	delete(o.Sessions, session.String())
	delete(r.byReal, session.String())
	if len(o.Sessions) > 0 {
		// Other sessions stay: only this one is told it left.
		u := r.presenceOf(o, o, p)
		r.svc.Router.Route(stanza.WithTo(u, session))
		return
	}
	o.Sessions[session.String()] = session // so the departing session hears it
	r.broadcastPresence(o, p)
	delete(o.Sessions, session.String())
	delete(r.occupants, o.Nick)
	r.maybeClose()
}

// remove takes an occupant out entirely (kick, ban, membership loss).
func (r *Room) remove(o *Occupant, p presOpts) {
	r.broadcastPresence(o, p)
	for k := range o.Sessions {
		delete(r.byReal, k)
	}
	delete(r.occupants, o.Nick)
	r.maybeClose()
}

func (r *Room) maybeClose() {
	if len(r.occupants) == 0 && !r.cfg.Persistent {
		r.destroyed = true
		r.svc.forget(r)
	}
}

func (r *Room) changeNick(o *Occupant, from jid.JID, nick string, e *xmlstream.Element, st *stanza.Stanza) {
	if other := r.occupants[nick]; other != nil && !other.Real.Equal(o.Real) {
		r.svc.reply(st, "conflict", "That nickname is in use")
		return
	}
	if other := r.occupants[nick]; other != nil {
		// Joining a nickname this user already holds from another session.
		delete(o.Sessions, from.String())
		other.Sessions[from.String()] = from
		r.byReal[from.String()] = other
		if len(o.Sessions) == 0 {
			delete(r.occupants, o.Nick)
		}
		r.svc.Router.Route(stanza.WithTo(r.presenceOf(other, other, presOpts{}), from))
		return
	}
	r.broadcastPresence(o, presOpts{typ: "unavailable", codes: []int{303}, nick: nick})
	delete(r.occupants, o.Nick)
	o.Nick = nick
	o.extra = clientExtra(e)
	r.occupants[nick] = o
	r.broadcastPresence(o, presOpts{})
}

// --- messages ---

func (r *Room) message(st *stanza.Stanza) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.destroyed {
		r.svc.reply(st, "item-not-found", "")
		return
	}
	o := r.byReal[st.From.String()]
	if st.Type == "error" {
		if o != nil {
			r.leave(o, st.From, presOpts{typ: "unavailable", codes: []int{333}})
		}
		return
	}
	e, err := xmlstream.ParseElement(st.Raw, "jabber:client", nil)
	if err != nil {
		return
	}
	if x := e.Child(NSUser, "x"); x != nil && st.Type != "groupchat" {
		r.mediated(st, o, x)
		return
	}
	if st.Type != "groupchat" {
		r.svc.reply(st, "bad-request", "Send type groupchat to the room, or chat to an occupant")
		return
	}
	if o == nil {
		r.svc.reply(st, "not-acceptable", "You are not in this room")
		return
	}
	if o.Role == RoleVisitor {
		r.svc.reply(st, "forbidden", "Visitors cannot speak in this room")
		return
	}
	subj := e.Child("jabber:client", "subject")
	if subj != nil && e.Child("jabber:client", "body") == nil {
		if o.Role != RoleModerator && !r.cfg.ChangeSubject {
			r.svc.reply(st, "forbidden", "Only moderators may change the subject")
			return
		}
		r.subject, r.subjectBy = subj.Text(), o.Nick
		r.save()
	}
	// Re-stamp: from the occupant JID, the service's occupant-id only.
	out := xmlstream.NewElement("jabber:client", "message", "from", r.nickJID(o.Nick).String(), "type", "groupchat")
	if st.ID != "" {
		out.SetAttr("id", st.ID)
	}
	for _, c := range e.Elements() {
		if c.Space != nsOccupant && c.Space != nsDelay && c.Space != mam.NSSID {
			out.Add(c) // stanza-ids are the room's to give (XEP-0359 §5)
		}
	}
	out.Add(xmlstream.NewElement(nsOccupant, "occupant-id", "id", o.id))
	if r.svc.MAM != nil && subj == nil && archivable(e) {
		id := mam.NewID()
		out.Add(xmlstream.NewElement(mam.NSSID, "stanza-id", "id", id, "by", r.jid.String()))
		nick := r.nickJID(o.Nick)
		r.svc.MAM.Archive(mam.Entry{Archive: r.jid.String(), ID: id, WithBare: r.jid.String(), WithFull: nick.String(),
			At: time.Now(), Stanza: out.Append(nil, "")})
	}
	live := stanza.FromElement(out)
	r.broadcast(live)
	if subj == nil && r.cfg.HistoryLength > 0 && e.Child("jabber:client", "body") != nil {
		now := time.Now().UTC()
		out.Add(xmlstream.NewElement(nsDelay, "delay", "from", r.jid.String(), "stamp", now.Format("2006-01-02T15:04:05.000Z")))
		r.history = append(r.history, historyItem{st: stanza.FromElement(out), at: now})
		if n := len(r.history) - r.cfg.HistoryLength; n > 0 {
			r.history = slices.Delete(r.history, 0, n)
		}
	}
}

// mediated handles invitations and declines sent through the room (§7.8.2).
func (r *Room) mediated(st *stanza.Stanza, o *Occupant, x *xmlstream.Element) {
	if inv := x.Child(NSUser, "invite"); inv != nil {
		if o == nil {
			r.svc.reply(st, "not-acceptable", "You are not in this room")
			return
		}
		aff := r.aff(o.Real)
		if r.cfg.MembersOnly && !r.cfg.AllowInvites && affRank(aff) < affRank(AffAdmin) {
			r.svc.reply(st, "forbidden", "Only admins may invite to this room")
			return
		}
		to, err := jid.Parse(inv.Attr("to"))
		if err != nil {
			r.svc.reply(st, "jid-malformed", "")
			return
		}
		if r.cfg.MembersOnly && affRank(r.aff(to.Bare())) < affRank(AffMember) {
			r.affs[to.Bare().String()] = AffMember // an invitation to a members-only room grants membership
			r.save()
		}
		reason := ""
		if rs := inv.Child(NSUser, "reason"); rs != nil {
			reason = rs.Text()
		}
		ux := xmlstream.NewElement(NSUser, "x")
		i := xmlstream.NewElement(NSUser, "invite", "from", st.From.Bare().String())
		if reason != "" {
			i.Add(xmlstream.NewElement(NSUser, "reason").AddText(reason))
		}
		ux.Add(i)
		if r.cfg.Password != "" {
			ux.Add(xmlstream.NewElement(NSUser, "password").AddText(r.cfg.Password))
		}
		body := st.From.Bare().String() + " invites you to the room " + r.jid.String()
		if reason != "" {
			body += ": " + reason
		}
		m := xmlstream.NewElement("jabber:client", "message", "from", r.jid.String(), "to", to.String(), "id", randomID()).
			Add(ux, xmlstream.NewElement("jabber:client", "body").AddText(body))
		r.svc.route(m)
		return
	}
	if dec := x.Child(NSUser, "decline"); dec != nil {
		to, err := jid.Parse(dec.Attr("to"))
		if err != nil {
			return
		}
		d := xmlstream.NewElement(NSUser, "decline", "from", st.From.Bare().String())
		if rs := dec.Child(NSUser, "reason"); rs != nil {
			d.Add(xmlstream.NewElement(NSUser, "reason").AddText(rs.Text()))
		}
		r.svc.route(xmlstream.NewElement("jabber:client", "message", "from", r.jid.String(), "to", to.String()).
			Add(xmlstream.NewElement(NSUser, "x").Add(d)))
		return
	}
	r.svc.reply(st, "bad-request", "")
}

// privateMessage relays a message to one occupant (§7.5).
func (r *Room) privateMessage(st *stanza.Stanza) {
	r.mu.Lock()
	defer r.mu.Unlock()
	o := r.byReal[st.From.String()]
	if st.Type == "error" {
		if o != nil {
			r.leave(o, st.From, presOpts{typ: "unavailable", codes: []int{333}})
		}
		return
	}
	if o == nil {
		r.svc.reply(st, "not-acceptable", "You are not in this room")
		return
	}
	if st.Type == "groupchat" {
		r.svc.reply(st, "bad-request", "")
		return
	}
	target := r.occupants[st.To.Resource()]
	if target == nil {
		r.svc.reply(st, "item-not-found", "No such occupant")
		return
	}
	switch r.cfg.AllowPM {
	case "none":
		r.svc.reply(st, "forbidden", "Private messages are disabled in this room")
		return
	case "moderators":
		if o.Role != RoleModerator {
			r.svc.reply(st, "forbidden", "Only moderators may send private messages here")
			return
		}
	case "participants":
		if o.Role == RoleVisitor {
			r.svc.reply(st, "forbidden", "Visitors may not send private messages here")
			return
		}
	}
	e, err := xmlstream.ParseElement(st.Raw, "jabber:client", nil)
	if err != nil {
		return
	}
	e.SetAttr("from", r.nickJID(o.Nick).String())
	e.Attrs = slices.DeleteFunc(e.Attrs, func(a xmlAttr) bool { return a.Name.Local == "to" && a.Name.Space == "" })
	if e.Child(NSUser, "x") == nil {
		e.Add(xmlstream.NewElement(NSUser, "x"))
	}
	r.sendTo(target, stanza.FromElement(e))
}

// occupantIQ handles iqs to room/nick: self-ping is answered here, the
// rest go to one of the occupant's sessions.
func (r *Room) occupantIQ(st *stanza.Stanza) {
	r.mu.Lock()
	defer r.mu.Unlock()
	o := r.byReal[st.From.String()]
	if o == nil {
		// XEP-0410: tells a client that thinks it is joined that it is not.
		r.svc.reply(st, "not-acceptable", "You are not in this room")
		return
	}
	target := r.occupants[st.To.Resource()]
	if target == nil {
		r.svc.reply(st, "item-not-found", "")
		return
	}
	if target == o && st.HasChild(nsPing) {
		r.svc.result(st, nil)
		return
	}
	for _, full := range target.Sessions {
		r.svc.forward(forwarded{room: r, from: st.From, id: st.ID, fromNick: o.Nick, toNick: target.Nick}, full, st)
		return
	}
}

// Wrong room passwords allowed per bare JID in pwWindow. After that every
// attempt fails, right or wrong, until the window has passed.
const (
	maxPasswordFails = 5
	pwWindow         = 15 * time.Minute
	maxPwFailJIDs    = 1000
)

type pwFail struct {
	start time.Time
	n     int
}

// checkPassword compares pw with the room's password in constant time and
// limits guessing. r.mu is held.
func (r *Room) checkPassword(who, pw string, now time.Time) bool {
	f := r.pwFails[who]
	if now.Sub(f.start) >= pwWindow {
		f = pwFail{start: now}
	}
	if f.n < maxPasswordFails && subtle.ConstantTimeCompare([]byte(pw), []byte(r.cfg.Password)) == 1 {
		delete(r.pwFails, who)
		return true
	}
	f.n++
	if r.pwFails == nil || len(r.pwFails) >= maxPwFailJIDs {
		r.pwFails = map[string]pwFail{}
	}
	r.pwFails[who] = f
	return false
}
