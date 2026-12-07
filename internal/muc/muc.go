// Package muc is the multi-user chat service (XEP-0045), with occupant
// ids (XEP-0421) and self-ping (XEP-0410). Rooms live in memory, each with
// its own lock; persistent rooms are written through to a Store.
package muc

import (
	"context"
	"crypto/rand"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"xmppd/internal/config"
	"xmppd/internal/jid"
	"xmppd/internal/mam"
	"xmppd/internal/router"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

const (
	NS          = "http://jabber.org/protocol/muc"
	NSUser      = NS + "#user"
	NSOwner     = NS + "#owner"
	NSAdmin     = NS + "#admin"
	nsRoomInfo  = NS + "#roominfo"
	nsRoomCfg   = NS + "#roomconfig"
	nsOccupant  = "urn:xmpp:occupant-id:0"
	nsSelfPing  = NS + "#self-ping-optimization"
	nsDiscoInfo = "http://jabber.org/protocol/disco#info"
	nsDiscoItem = "http://jabber.org/protocol/disco#items"
	nsPing      = "urn:xmpp:ping"
	nsDelay     = "urn:xmpp:delay"
	nsData      = "jabber:x:data"
	nsStanzas   = "urn:ietf:params:xml:ns:xmpp-stanzas"

	storeTimeout = 5 * time.Second
	iqTimeout    = 60 * time.Second
)

// Service is the MUC service of every served domain.
type Service struct {
	Config *config.Holder
	Router *router.Router
	Store  Store
	Log    *slog.Logger
	// LocalUser reports whether a JID is an account of this server.
	LocalUser func(jid.JID) bool
	// MAM archives room messages (XEP-0313); nil turns room archives off.
	MAM *mam.Writer

	mu    sync.Mutex
	rooms map[string]*Room

	iqMu    sync.Mutex
	pending map[string]forwarded // forwarded occupant iqs, by the id sent
}

type forwarded struct {
	room     *Room
	from     jid.JID // the requester's real JID
	id       string  // the requester's id
	fromNick string  // the requester's nick, the 'from' the target saw
	toNick   string  // the target's nick
}

// New creates a service.
func New(cfg *config.Holder, r *router.Router, store Store, localUser func(jid.JID) bool, log *slog.Logger) *Service {
	return &Service{Config: cfg, Router: r, Store: store, Log: log, LocalUser: localUser,
		rooms: map[string]*Room{}, pending: map[string]forwarded{}}
}

// Load restores persistent rooms.
func (s *Service) Load(ctx context.Context) error {
	all, err := s.Store.All(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, st := range all {
		j, err := jid.Parse(st.JID)
		if err != nil {
			continue
		}
		s.rooms[j.String()] = restore(s, j, st)
	}
	s.Log.Info("rooms loaded", "count", len(all))
	return nil
}

// IsHost reports whether domain is the MUC service of a served domain.
func (s *Service) IsHost(domain string) bool {
	cfg := s.Config.Load()
	for _, d := range cfg.Server.Domains {
		if cfg.MUC.Host(d) == domain {
			return true
		}
	}
	return false
}

// room returns an existing room.
func (s *Service) room(j jid.JID) *Room {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rooms[j.String()]
}

// Rooms returns every room, sorted by JID.
func (s *Service) Rooms() []*Room {
	s.mu.Lock()
	out := make([]*Room, 0, len(s.rooms))
	for _, r := range s.rooms {
		out = append(out, r)
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].jid.String() < out[j].jid.String() })
	return out
}

// Room returns a room by JID, or nil.
func (s *Service) Room(roomJID string) *Room {
	j, err := jid.Parse(roomJID)
	if err != nil {
		return nil
	}
	return s.room(j)
}

func (s *Service) forget(r *Room) {
	s.mu.Lock()
	if s.rooms[r.jid.String()] == r {
		delete(s.rooms, r.jid.String())
	}
	s.mu.Unlock()
}

// create makes a room for its first occupant, or returns the one another
// request just made.
func (s *Service) create(j jid.JID) (*Room, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.rooms[j.String()]; r != nil {
		return r, false
	}
	m := s.Config.Load().MUC
	secret := make([]byte, 16)
	rand.Read(secret)
	r := newRoom(s, j, Config{
		Public: m.DefaultPublic, Persistent: m.DefaultPersistent, WhoIs: "moderators",
		MaxOccupants: m.MaxOccupants, AllowPM: "anyone", HistoryLength: m.HistoryLength,
	}, secret)
	s.rooms[j.String()] = r
	return r, true
}

// Handle processes a stanza addressed to the service or one of its rooms.
func (s *Service) Handle(st *stanza.Stanza) {
	if !s.Config.Load().MUC.Enabled {
		s.reply(st, "service-unavailable", "Group chat is disabled")
		return
	}
	to := st.To
	if to.Local() == "" {
		if to.Resource() == "" && st.Name == "iq" {
			s.serviceIQ(st)
		} else {
			s.reply(st, "service-unavailable", "")
		}
		return
	}
	roomJID := to.Bare()
	r := s.room(roomJID)
	switch st.Name {
	case "presence":
		if to.Resource() == "" {
			if st.Type == "" {
				s.reply(st, "jid-malformed", "A nickname is required")
			}
			return
		}
		if r == nil {
			if st.Type != "" {
				return
			}
			if !s.mayCreate(st.From) {
				s.reply(st, "not-allowed", "Room creation is restricted")
				return
			}
			if s.ownedRooms(st.From.Bare().String()) >= maxOwnedRooms {
				s.reply(st, "resource-constraint", "You own too many rooms")
				return
			}
			var created bool
			r, created = s.create(roomJID)
			r.presence(st, created)
			return
		}
		r.presence(st, false)
	case "message":
		if r == nil {
			s.reply(st, "item-not-found", "")
			return
		}
		if to.Resource() == "" {
			r.message(st)
		} else {
			r.privateMessage(st)
		}
	case "iq":
		if st.Type == "result" || st.Type == "error" {
			s.iqResponse(st)
			return
		}
		if r == nil {
			s.reply(st, "item-not-found", "")
			return
		}
		if to.Resource() == "" {
			r.iq(st)
		} else {
			r.occupantIQ(st)
		}
	}
}

// maxOwnedRooms is how many rooms one user may own before creating more is
// refused (ASVS D1). Admins create rooms in the console without this limit.
const maxOwnedRooms = 100

// ownedRooms counts the rooms who owns.
func (s *Service) ownedRooms(who string) int {
	s.mu.Lock()
	rooms := make([]*Room, 0, len(s.rooms))
	for _, r := range s.rooms {
		rooms = append(rooms, r)
	}
	s.mu.Unlock()
	n := 0
	for _, r := range rooms {
		r.mu.Lock()
		if r.affs[who] == AffOwner && !r.destroyed {
			n++
		}
		r.mu.Unlock()
	}
	return n
}

func (s *Service) mayCreate(who jid.JID) bool {
	switch s.Config.Load().MUC.RoomCreation {
	case "anyone":
		return true
	case "admins":
		return false
	}
	return s.LocalUser(who)
}

// --- sending ---

func (s *Service) route(e *xmlstream.Element) { s.Router.Route(stanza.FromElement(e)) }

// reply sends an error for st.
func (s *Service) reply(st *stanza.Stanza, cond, text string) {
	if st.Type == "error" || (st.Name == "iq" && st.Type == "result") {
		return
	}
	e := st.ErrorReply(st.To, stanza.ErrorType(cond), cond, text)
	if e != nil {
		s.Router.Route(e)
	}
}

func (s *Service) result(st *stanza.Stanza, payload *xmlstream.Element) {
	s.Router.Route(stanza.IQResult(st, st.To, payload))
}

// --- the service itself ---

func (s *Service) serviceIQ(st *stanza.Stanza) {
	e, err := xmlstream.ParseElement(st.Raw, xmlstream.NSClient, nil)
	if err != nil || len(e.Elements()) != 1 || st.Type != "get" {
		s.reply(st, "service-unavailable", "")
		return
	}
	q := e.Elements()[0]
	switch {
	case q.Space == nsDiscoInfo && q.Attr("node") == "":
		out := xmlstream.NewElement(nsDiscoInfo, "query").Add(
			xmlstream.NewElement(nsDiscoInfo, "identity", "category", "conference", "type", "text", "name", "Group chat"),
			feature(NS), feature(nsDiscoInfo), feature(nsDiscoItem), feature(nsOccupant), feature(nsSelfPing))
		s.result(st, out)
	case q.Space == nsDiscoItem && q.Attr("node") == "":
		out := xmlstream.NewElement(nsDiscoItem, "query")
		for _, r := range s.Rooms() {
			if r.jid.Domain() != st.To.Domain() {
				continue
			}
			r.mu.Lock()
			if r.cfg.Public && !r.destroyed {
				name := r.cfg.Name
				if name == "" {
					name = r.jid.Local()
				}
				out.Add(xmlstream.NewElement(nsDiscoItem, "item", "jid", r.jid.String(), "name", name))
			}
			r.mu.Unlock()
		}
		s.result(st, out)
	case q.Space == nsPing:
		s.result(st, nil)
	default:
		s.reply(st, "service-unavailable", "")
	}
}

func feature(v string) *xmlstream.Element {
	return xmlstream.NewElement(nsDiscoInfo, "feature", "var", v)
}

// --- forwarded iqs between occupants ---

func (s *Service) forward(f forwarded, target jid.JID, st *stanza.Stanza) {
	e, err := xmlstream.ParseElement(st.Raw, xmlstream.NSClient, nil)
	if err != nil {
		return
	}
	id := "muc-" + randomID()
	s.iqMu.Lock()
	s.pending[id] = f
	s.iqMu.Unlock()
	time.AfterFunc(iqTimeout, func() {
		s.iqMu.Lock()
		delete(s.pending, id)
		s.iqMu.Unlock()
	})
	e.SetAttr("id", id)
	e.SetAttr("from", f.room.jid.String()+"/"+f.fromNick)
	e.SetAttr("to", target.String())
	s.route(e)
}

func (s *Service) iqResponse(st *stanza.Stanza) {
	s.iqMu.Lock()
	f, ok := s.pending[st.ID]
	delete(s.pending, st.ID)
	s.iqMu.Unlock()
	if !ok || st.To.Resource() != f.fromNick {
		return
	}
	e, err := xmlstream.ParseElement(st.Raw, xmlstream.NSClient, nil)
	if err != nil {
		return
	}
	e.SetAttr("id", f.id)
	e.SetAttr("from", f.room.jid.String()+"/"+f.toNick)
	e.SetAttr("to", f.from.String())
	s.route(e)
}

func randomID() string {
	b := make([]byte, 9)
	rand.Read(b)
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	var sb strings.Builder
	for _, c := range b {
		sb.WriteByte(chars[int(c)%len(chars)])
	}
	return sb.String()
}
