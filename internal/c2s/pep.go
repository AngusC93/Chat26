package c2s

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"xmppd/internal/directory"
	"xmppd/internal/jid"
	"xmppd/internal/pep"
	"xmppd/internal/stanza"
	"xmppd/internal/vcard"
	"xmppd/internal/xmlstream"
)

// Personal eventing (XEP-0163): every account is a pubsub service with
// auto-created nodes. Supported: publish (with publish-options), items,
// retract, create, and owner configure/delete/purge. Subscriptions are
// implicit: contacts allowed by the access model whose client advertises
// node+notify (XEP-0115) get notifications, and the last item when they
// come online. Bookmarks (XEP-0402) and private PEP (XEP-0223) are plain
// uses of this with publish-options.

const (
	nsPubSub         = "http://jabber.org/protocol/pubsub"
	nsPubSubOwner    = nsPubSub + "#owner"
	nsPubSubEvent    = nsPubSub + "#event"
	nsPubSubErrors   = nsPubSub + "#errors"
	nsPublishOptions = nsPubSub + "#publish-options"
	nsNodeConfig     = nsPubSub + "#node_config"
	nodeAvatarData   = "urn:xmpp:avatar:data"
	nodeAvatarMeta   = "urn:xmpp:avatar:metadata"
	nsVCardUpdate    = "vcard-temp:x:update"

	maxPEPAccounts = 100000
	maxSeenPerUser = 1000
	maxPEPNodes    = 100
)

var pepFeatures = []string{
	nsPubSub + "#publish", nsPubSub + "#publish-options", nsPubSub + "#auto-create", nsPubSub + "#create-nodes",
	nsPubSub + "#retrieve-items", nsPubSub + "#retract-items", nsPubSub + "#delete-nodes", nsPubSub + "#purge-nodes",
	nsPubSub + "#config-node", nsPubSub + "#persistent-items", nsPubSub + "#last-published", nsPubSub + "#multi-items",
	nsPubSub + "#access-presence", nsPubSub + "#access-open", nsPubSub + "#access-whitelist", nsPubSub + "#access-roster",
	nsPubSub + "#filtered-notifications", nsPubSub + "#item-ids",
}

// --- cache ---

type pepAccount struct {
	mu     sync.Mutex
	loaded bool
	nodes  map[string]*pep.NodeItems
}

type pepCache struct {
	mu sync.Mutex
	m  map[string]*pepAccount
}

// pepLock returns owner's PEP data, loaded and locked. The caller unlocks.
func (srv *Server) pepLock(ctx context.Context, owner string) (*pepAccount, error) {
	c := &srv.pepData
	c.mu.Lock()
	if c.m == nil || len(c.m) >= maxPEPAccounts {
		c.m = map[string]*pepAccount{}
	}
	acc := c.m[owner]
	if acc == nil {
		acc = &pepAccount{}
		c.m[owner] = acc
	}
	c.mu.Unlock()
	acc.mu.Lock()
	if !acc.loaded {
		list, err := srv.PEP.Load(ctx, owner)
		if err != nil {
			acc.mu.Unlock()
			return nil, err
		}
		acc.nodes = make(map[string]*pep.NodeItems, len(list))
		for i := range list {
			acc.nodes[list[i].Name] = &list[i]
		}
		acc.loaded = true
	}
	return acc, nil
}

// pepNodes returns a copy of owner's nodes, with the directory avatar.
func (srv *Server) pepNodes(ctx context.Context, owner jid.JID) (map[string]pep.NodeItems, error) {
	acc, err := srv.pepLock(ctx, owner.String())
	if err != nil {
		return nil, err
	}
	out := make(map[string]pep.NodeItems, len(acc.nodes)+2)
	for k, n := range acc.nodes {
		out[k] = pep.NodeItems{Node: n.Node, Items: slices.Clone(n.Items)}
	}
	acc.mu.Unlock()
	if a := srv.dirAvatar(owner); a != nil {
		for k, n := range a.nodes() {
			out[k] = n
		}
	}
	return out, nil
}

// --- directory avatars (XEP-0084 from the vCard PHOTO mapping, XEP-0398) ---

type avatar struct {
	user        *directory.User
	id, typ     string
	data        []byte
	metaPayload []byte
	dataPayload []byte
}

func (a *avatar) nodes() map[string]pep.NodeItems {
	n := func(name string, payload []byte) pep.NodeItems {
		return pep.NodeItems{Node: pep.Node{Name: name, Access: pep.AccessPresence, MaxItems: 1},
			Items: []pep.Item{{ID: a.id, Payload: payload}}}
	}
	return map[string]pep.NodeItems{nodeAvatarMeta: n(nodeAvatarMeta, a.metaPayload), nodeAvatarData: n(nodeAvatarData, a.dataPayload)}
}

// photoMapped reports whether avatars come from the directory, which
// makes the avatar nodes read-only.
func (srv *Server) photoMapped() bool {
	_, ok := srv.Config.Load().LDAP.VCardMap["PHOTO"]
	return ok && srv.Directory != nil
}

// dirAvatar returns the user's directory photo as an avatar, or nil.
func (srv *Server) dirAvatar(user jid.JID) *avatar {
	if !srv.photoMapped() {
		return nil
	}
	snap := srv.Directory.Load()
	if snap == nil || user.Domain() != snap.Domain {
		return nil
	}
	u := snap.Users[user.Local()]
	if u == nil {
		return nil
	}
	if a, ok := srv.avatars.Load(user.Local()); ok && a.(*avatar).user == u {
		return a.(*avatar)
	}
	attr := strings.ToLower(srv.Config.Load().LDAP.VCardMap["PHOTO"])
	p := vcard.Photo(u.Attrs[attr])
	if p == nil {
		return nil
	}
	sum := sha1.Sum(p.Data)
	a := &avatar{user: u, id: hex.EncodeToString(sum[:]), typ: p.Type, data: p.Data}
	a.metaPayload = xmlstream.NewElement(nodeAvatarMeta, "metadata").Add(
		xmlstream.NewElement(nodeAvatarMeta, "info", "bytes", strconv.Itoa(len(p.Data)), "id", a.id, "type", p.Type)).Append(nil, "")
	a.dataPayload = xmlstream.NewElement(nodeAvatarData, "data").AddText(base64.StdEncoding.EncodeToString(p.Data)).Append(nil, "")
	srv.avatars.Store(user.Local(), a)
	return a
}

// --- access ---

// pepReaders returns the bare JIDs allowed to read owner's presence-access
// nodes: contacts with a subscription from the owner.
func (srv *Server) pepReaders(ctx context.Context, owner jid.JID) map[string]bool {
	items, err := srv.Roster.Get(ctx, owner.String())
	if err != nil {
		srv.Log.Error("roster read for pep", "err", err)
		return nil
	}
	out := map[string]bool{}
	for _, it := range items {
		if it.HasFrom() {
			out[it.JID] = true
		}
	}
	return out
}

func (srv *Server) canRead(owner jid.JID, n pep.Node, req jid.JID, readers map[string]bool) bool {
	if req.Bare().Equal(owner) {
		return true
	}
	if srv.blocks(owner, req) {
		return false
	}
	switch n.Access {
	case pep.AccessOpen:
		return true
	case pep.AccessWhitelist:
		return false
	}
	return readers[req.Bare().String()]
}

// --- presence tracking ---

type seenPresence struct {
	mu sync.Mutex
	m  map[string]map[string]string // local user bare -> other's full JID -> caps ver
}

// onPresenceSeen (router.OnPresence) records who is online towards a
// local account, and sends newly arrived clients the account's last items.
func (srv *Server) onPresenceSeen(st *stanza.Stanza) {
	user := st.To.Bare()
	from := st.From
	if from.IsZero() || from.Bare().Equal(user) || from.Local() == "" {
		return
	}
	// A room relaying an occupant's presence: the occupant is not online
	// towards this account, and an event sent to room/nick would go back
	// into the room while it is still delivering this presence.
	if st.HasChild(nsMUCUser) {
		return
	}
	s := &srv.seen
	key := user.String()
	if st.Type == "unavailable" {
		s.mu.Lock()
		if from.IsBare() {
			for k := range s.m[key] {
				if strings.HasPrefix(k, from.String()+"/") {
					delete(s.m[key], k)
				}
			}
		} else {
			delete(s.m[key], from.String())
		}
		if len(s.m[key]) == 0 {
			delete(s.m, key)
		}
		s.mu.Unlock()
		return
	}
	if from.IsBare() {
		return
	}
	ver := capsOf(st)
	s.mu.Lock()
	if s.m == nil {
		s.m = map[string]map[string]string{}
	}
	if s.m[key] == nil {
		s.m[key] = map[string]string{}
	}
	prev, existed := s.m[key][from.String()]
	if existed || len(s.m[key]) < maxSeenPerUser {
		s.m[key][from.String()] = ver
	}
	s.mu.Unlock()
	if existed && prev == ver {
		return
	}
	srv.sendLastItems(user, from, ver)
}

// sendLastItems sends 'to' the newest item of each of owner's nodes it
// may read and wants notifications for.
func (srv *Server) sendLastItems(owner, to jid.JID, ver string) {
	srv.withFeatures(ver, to, owner.DomainJID(), func(features map[string]bool) {
		ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
		defer cancel()
		nodes, err := srv.pepNodes(ctx, owner)
		if err != nil || len(nodes) == 0 {
			return
		}
		var readers map[string]bool
		if !to.Bare().Equal(owner) {
			readers = srv.pepReaders(ctx, owner)
		}
		for name, n := range nodes {
			if len(n.Items) == 0 || !features[name+"+notify"] || srv.omemoRefused(name) || !srv.canRead(owner, n.Node, to, readers) {
				continue
			}
			last := n.Items[len(n.Items)-1]
			srv.Router.Route(pepEvent(owner, to, itemsEvent(name, pepEventItem(last))))
		}
	})
}

// --- notifications ---

func pepEventItem(it pep.Item) *xmlstream.Element {
	e := xmlstream.NewElement(nsPubSubEvent, "item", "id", it.ID)
	if p, err := xmlstream.ParseElement(it.Payload, "", nil); err == nil {
		e.Add(p)
	}
	return e
}

func itemsEvent(node string, children ...*xmlstream.Element) *xmlstream.Element {
	items := xmlstream.NewElement(nsPubSubEvent, "items", "node", node)
	for _, c := range children {
		items.Add(c)
	}
	return items
}

func pepEvent(owner, to jid.JID, payload *xmlstream.Element) *stanza.Stanza {
	m := xmlstream.NewElement(xmlstream.NSClient, "message", "from", owner.String(), "to", to.String(),
		"type", "headline", "id", "pep-"+newID()[:12])
	m.Add(xmlstream.NewElement(nsPubSubEvent, "event").Add(payload))
	return stanza.FromElement(m)
}

// notify sends an event about owner's node to every interested client
// allowed to see it: the owner's own resources and contacts online
// towards the owner.
func (srv *Server) notify(owner jid.JID, n pep.Node, payload *xmlstream.Element) {
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	send := func(to jid.JID, ver string) {
		srv.withFeatures(ver, to, owner.DomainJID(), func(f map[string]bool) {
			if f[n.Name+"+notify"] {
				srv.Router.Route(pepEvent(owner, to, payload))
			}
		})
	}
	for _, r := range srv.Router.Table.Resources(owner) {
		if ss, ok := r.(*session); ok && ss.available.Load() {
			if v := ss.capsVer.Load(); v != nil {
				send(ss.jid, *v)
			}
		}
	}
	if n.Access == pep.AccessWhitelist {
		return
	}
	srv.seen.mu.Lock()
	targets := make(map[string]string, len(srv.seen.m[owner.String()]))
	for k, v := range srv.seen.m[owner.String()] {
		targets[k] = v
	}
	srv.seen.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	readers := srv.pepReaders(ctx, owner)
	for full, ver := range targets {
		to, err := jid.Parse(full)
		if err == nil && srv.canRead(owner, n, to, readers) {
			send(to, ver)
		}
	}
}

// --- protocol ---

func (srv *Server) pepError(st *stanza.Stanza, cond, app string, appAttrs ...string) {
	if st.Type == "error" || st.Type == "result" {
		return
	}
	e := xmlstream.NewElement(xmlstream.NSClient, "iq", "type", "error", "id", st.ID, "from", st.To.String(), "to", st.From.String())
	er := xmlstream.NewElement(xmlstream.NSClient, "error", "type", stanza.ErrorType(cond)).
		Add(xmlstream.NewElement("urn:ietf:params:xml:ns:xmpp-stanzas", cond))
	if app != "" {
		er.Add(xmlstream.NewElement(nsPubSubErrors, app, appAttrs...))
	}
	srv.Router.DeliverTo(st.From, stanza.FromElement(e.Add(er)))
}

// formValues reads a data form's fields.
func formValues(x *xmlstream.Element) map[string]string {
	out := map[string]string{}
	if x == nil {
		return out
	}
	for _, f := range x.Elements() {
		if f.Local == "field" {
			if v := f.Child(nsDataForm, "value"); v != nil {
				out[f.Attr("var")] = v.Text()
			} else {
				out[f.Attr("var")] = ""
			}
		}
	}
	return out
}

// nodeOptions applies publish-options or a configuration form to n. It
// reports false for values this service cannot honour.
func nodeOptions(n *pep.Node, form map[string]string) (set map[string]bool, ok bool) {
	set = map[string]bool{}
	if v, has := form["pubsub#access_model"]; has {
		switch v {
		case pep.AccessPresence, pep.AccessOpen, pep.AccessWhitelist, pep.AccessRoster:
			n.Access = v
			set["access"] = true
		default:
			return nil, false
		}
	}
	if v, has := form["pubsub#max_items"]; has {
		if v == "max" {
			n.MaxItems = 0
		} else if i, err := strconv.Atoi(v); err == nil && i > 0 {
			n.MaxItems = i
		} else {
			return nil, false
		}
		set["max"] = true
	}
	if v, has := form["pubsub#persist_items"]; has && v != "1" && v != "true" {
		return nil, false // items are always persisted
	}
	return set, true
}

func configForm(n pep.Node) *xmlstream.Element {
	field := func(v, val string) *xmlstream.Element {
		return xmlstream.NewElement(nsDataForm, "field", "var", v).Add(xmlstream.NewElement(nsDataForm, "value").AddText(val))
	}
	max := "max"
	if n.MaxItems > 0 {
		max = strconv.Itoa(n.MaxItems)
	}
	f := field("FORM_TYPE", nsNodeConfig)
	f.SetAttr("type", "hidden")
	return xmlstream.NewElement(nsDataForm, "x", "type", "form").Add(f,
		field("pubsub#access_model", n.Access), field("pubsub#max_items", max), field("pubsub#persist_items", "1"))
}

// pepIQ handles pubsub requests to a local account.
func (srv *Server) pepIQ(st *stanza.Stanza, child *xmlstream.Element, isOwner bool) {
	owner := st.To.Bare()
	if !srv.accountExists(owner) {
		srv.replyError(st, stanza.ServiceUnavailable)
		return
	}
	if (st.Type == "set" || child.Space == nsPubSubOwner) && !isOwner {
		srv.replyError(st, stanza.Forbidden)
		return
	}
	ops := child.Elements()
	if len(ops) == 0 {
		srv.replyError(st, stanza.BadRequest)
		return
	}
	op := ops[0]
	node := op.Attr("node")
	if srv.omemoRefused(node) {
		srv.replyError(st, stanza.Forbidden)
		return
	}
	if child.Space == nsPubSub {
		switch {
		case st.Type == "get" && op.Local == "items":
			srv.pepItems(st, owner, op)
		case st.Type == "set" && op.Local == "publish":
			var opts *xmlstream.Element
			if po := child.Child(nsPubSub, "publish-options"); po != nil {
				opts = po.Child(nsDataForm, "x")
			}
			srv.pepPublish(st, owner, op, opts)
		case st.Type == "set" && op.Local == "retract":
			srv.pepRetract(st, owner, op)
		case st.Type == "set" && op.Local == "create":
			var cfg *xmlstream.Element
			if c := child.Child(nsPubSub, "configure"); c != nil {
				cfg = c.Child(nsDataForm, "x")
			}
			srv.pepCreate(st, owner, node, cfg)
		default:
			srv.pepError(st, stanza.FeatureNotImplemented, "unsupported", "feature", op.Local)
		}
		return
	}
	// pubsub#owner
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	acc, err := srv.pepLock(ctx, owner.String())
	if err != nil {
		srv.Log.Error("pep load", "err", err)
		srv.replyError(st, stanza.InternalServerError)
		return
	}
	n := acc.nodes[node]
	if n == nil {
		acc.mu.Unlock()
		srv.replyError(st, stanza.ItemNotFound)
		return
	}
	cfg := n.Node
	switch {
	case op.Local == "configure" && st.Type == "get":
		acc.mu.Unlock()
		q := xmlstream.NewElement(nsPubSubOwner, "pubsub").Add(xmlstream.NewElement(nsPubSubOwner, "configure", "node", node).Add(configForm(cfg)))
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, jid.JID{}, q))
	case op.Local == "configure" && st.Type == "set":
		if _, ok := nodeOptions(&cfg, formValues(op.Child(nsDataForm, "x"))); !ok {
			acc.mu.Unlock()
			srv.replyError(st, stanza.NotAcceptable)
			return
		}
		err = srv.PEP.PutNode(ctx, owner.String(), cfg)
		if err == nil {
			n.Node = cfg
			if len(n.Items) > cfg.Limit() {
				n.Items = n.Items[len(n.Items)-cfg.Limit():]
			}
		}
		acc.mu.Unlock()
		srv.pepDone(st, err)
	case op.Local == "delete" && st.Type == "set":
		err = srv.PEP.DeleteNode(ctx, owner.String(), node)
		if err == nil {
			delete(acc.nodes, node)
		}
		acc.mu.Unlock()
		srv.pepDone(st, err)
		if err == nil {
			srv.notify(owner, cfg, xmlstream.NewElement(nsPubSubEvent, "delete", "node", node))
			srv.pepChanged(owner, node)
		}
	case op.Local == "purge" && st.Type == "set":
		for _, it := range n.Items {
			if err = srv.PEP.DeleteItem(ctx, owner.String(), node, it.ID); err != nil {
				break
			}
		}
		if err == nil {
			n.Items = nil
		}
		acc.mu.Unlock()
		srv.pepDone(st, err)
		if err == nil {
			srv.notify(owner, cfg, xmlstream.NewElement(nsPubSubEvent, "purge", "node", node))
			srv.pepChanged(owner, node)
		}
	default:
		acc.mu.Unlock()
		srv.pepError(st, stanza.FeatureNotImplemented, "unsupported", "feature", op.Local)
	}
}

func (srv *Server) pepDone(st *stanza.Stanza, err error) {
	if err != nil {
		srv.Log.Error("pep write", "err", err)
		srv.replyError(st, stanza.InternalServerError)
		return
	}
	srv.Router.DeliverTo(st.From, stanza.IQResult(st, jid.JID{}, nil))
}

func (srv *Server) pepItems(st *stanza.Stanza, owner jid.JID, op *xmlstream.Element) {
	node := op.Attr("node")
	if node == "" {
		srv.pepError(st, stanza.BadRequest, "nodeid-required")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	nodes, err := srv.pepNodes(ctx, owner)
	if err != nil {
		srv.Log.Error("pep load", "err", err)
		srv.replyError(st, stanza.InternalServerError)
		return
	}
	n, ok := nodes[node]
	var readers map[string]bool
	if ok && n.Access != pep.AccessOpen && !st.From.Bare().Equal(owner) {
		readers = srv.pepReaders(ctx, owner)
	}
	if !ok || !srv.canRead(owner, n.Node, st.From, readers) {
		srv.replyError(st, stanza.ItemNotFound) // do not reveal whether it exists
		return
	}
	items := n.Items
	var want []string
	for _, it := range op.Elements() {
		if it.Local == "item" && it.Attr("id") != "" {
			want = append(want, it.Attr("id"))
		}
	}
	if len(want) > 0 {
		items = slices.DeleteFunc(slices.Clone(items), func(it pep.Item) bool { return !slices.Contains(want, it.ID) })
	} else if m, err := strconv.Atoi(op.Attr("max_items")); err == nil && m >= 0 && m < len(items) {
		items = items[len(items)-m:]
	}
	out := xmlstream.NewElement(nsPubSub, "items", "node", node)
	for _, it := range items {
		e := xmlstream.NewElement(nsPubSub, "item", "id", it.ID)
		if p, err := xmlstream.ParseElement(it.Payload, "", nil); err == nil {
			e.Add(p)
		}
		out.Add(e)
	}
	srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, xmlstream.NewElement(nsPubSub, "pubsub").Add(out)))
}

// avatarNodeReadOnly reports whether owner's avatar comes from the
// directory, which makes the avatar nodes read-only.
func (srv *Server) avatarNodeReadOnly(owner jid.JID, node string) bool {
	return (node == nodeAvatarData || node == nodeAvatarMeta) && srv.dirAvatar(owner) != nil
}

func (srv *Server) pepCreate(st *stanza.Stanza, owner jid.JID, node string, cfg *xmlstream.Element) {
	if node == "" {
		srv.pepError(st, stanza.NotAcceptable, "nodeid-required") // instant nodes make no sense in PEP
		return
	}
	if srv.avatarNodeReadOnly(owner, node) {
		srv.replyError(st, stanza.NotAllowed)
		return
	}
	n := pep.Node{Name: node, Access: pep.AccessPresence, MaxItems: 1}
	if _, ok := nodeOptions(&n, formValues(cfg)); !ok {
		srv.replyError(st, stanza.NotAcceptable)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	acc, err := srv.pepLock(ctx, owner.String())
	if err != nil {
		srv.pepDone(st, err)
		return
	}
	defer acc.mu.Unlock()
	if acc.nodes[node] != nil {
		srv.replyError(st, stanza.Conflict)
		return
	}
	if len(acc.nodes) >= maxPEPNodes {
		srv.replyError(st, stanza.ResourceConstraint)
		return
	}
	if err = srv.PEP.PutNode(ctx, owner.String(), n); err == nil {
		acc.nodes[node] = &pep.NodeItems{Node: n}
	}
	srv.pepDone(st, err)
}

var (
	errPrecondition = errors.New("pep: node exists with another configuration")
	errTooManyNodes = errors.New("pep: too many nodes")
)

// pepPut stores it as the newest item of owner's node want.Name, creating
// the node with want's configuration if needed. Options named in set must
// match an existing node. It returns the node's configuration; the caller
// sends notifications.
func (srv *Server) pepPut(ctx context.Context, owner jid.JID, want pep.Node, set map[string]bool, it pep.Item) (pep.Node, error) {
	acc, err := srv.pepLock(ctx, owner.String())
	if err != nil {
		return pep.Node{}, err
	}
	defer acc.mu.Unlock()
	n := acc.nodes[want.Name]
	if n == nil {
		if len(acc.nodes) >= maxPEPNodes {
			return pep.Node{}, errTooManyNodes
		}
		if err := srv.PEP.PutNode(ctx, owner.String(), want); err != nil {
			return pep.Node{}, err
		}
		n = &pep.NodeItems{Node: want}
		acc.nodes[want.Name] = n
	} else if set["access"] && want.Access != n.Access || set["max"] && want.MaxItems != n.MaxItems {
		// XEP-0060 §7.1.5: the node exists with another configuration.
		return pep.Node{}, errPrecondition
	}
	if err := srv.PEP.PutItem(ctx, owner.String(), want.Name, it, n.Limit()); err != nil {
		return pep.Node{}, err
	}
	n.Items = slices.DeleteFunc(n.Items, func(x pep.Item) bool { return x.ID == it.ID })
	n.Items = append(n.Items, it)
	if len(n.Items) > n.Limit() {
		n.Items = n.Items[len(n.Items)-n.Limit():]
	}
	return n.Node, nil
}

// pepRemove deletes items from owner's node. found is false when the node
// does not exist.
func (srv *Server) pepRemove(ctx context.Context, owner jid.JID, node string, ids []string) (cfg pep.Node, found bool, err error) {
	acc, err := srv.pepLock(ctx, owner.String())
	if err != nil {
		return pep.Node{}, false, err
	}
	defer acc.mu.Unlock()
	n := acc.nodes[node]
	if n == nil {
		return pep.Node{}, false, nil
	}
	for _, id := range ids {
		if err = srv.PEP.DeleteItem(ctx, owner.String(), node, id); err != nil {
			break
		}
		n.Items = slices.DeleteFunc(n.Items, func(x pep.Item) bool { return x.ID == id })
	}
	return n.Node, true, err
}

func retractEvent(node string, ids ...string) *xmlstream.Element {
	var rs []*xmlstream.Element
	for _, id := range ids {
		rs = append(rs, xmlstream.NewElement(nsPubSubEvent, "retract", "id", id))
	}
	return itemsEvent(node, rs...)
}

// pepChanged runs the server's own reactions to a change of owner's node.
func (srv *Server) pepChanged(owner jid.JID, node string) {
	if node == nodeAvatarMeta {
		srv.avatarChanged(owner)
	}
}

func (srv *Server) pepPublish(st *stanza.Stanza, owner jid.JID, op, opts *xmlstream.Element) {
	node := op.Attr("node")
	if node == "" {
		srv.pepError(st, stanza.BadRequest, "nodeid-required")
		return
	}
	if srv.avatarNodeReadOnly(owner, node) {
		// The directory supplies this user's avatar.
		srv.replyError(st, stanza.NotAllowed)
		return
	}
	items := op.Elements()
	if len(items) != 1 || items[0].Local != "item" {
		srv.pepError(st, stanza.BadRequest, "item-required")
		return
	}
	payload := items[0].Elements()
	if len(payload) != 1 {
		srv.pepError(st, stanza.BadRequest, "payload-required")
		return
	}
	id := items[0].Attr("id")
	if id == "" {
		id = newID()[:16]
	}
	want := pep.Node{Name: node, Access: pep.AccessPresence, MaxItems: 1}
	set, ok := nodeOptions(&want, formValues(opts))
	if !ok {
		srv.pepError(st, stanza.Conflict, "precondition-not-met")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	it := pep.Item{ID: id, Payload: payload[0].Append(nil, ""), Published: time.Now().UTC()}
	cfg, err := srv.pepPut(ctx, owner, want, set, it)
	switch {
	case errors.Is(err, errPrecondition):
		srv.pepError(st, stanza.Conflict, "precondition-not-met")
		return
	case errors.Is(err, errTooManyNodes):
		srv.replyError(st, stanza.ResourceConstraint)
		return
	case err != nil:
		srv.pepDone(st, err)
		return
	}
	res := xmlstream.NewElement(nsPubSub, "pubsub").Add(
		xmlstream.NewElement(nsPubSub, "publish", "node", node).Add(xmlstream.NewElement(nsPubSub, "item", "id", id)))
	srv.Router.DeliverTo(st.From, stanza.IQResult(st, jid.JID{}, res))
	srv.notify(owner, cfg, itemsEvent(node, pepEventItem(it)))
	srv.pepChanged(owner, node)
}

func (srv *Server) pepRetract(st *stanza.Stanza, owner jid.JID, op *xmlstream.Element) {
	node := op.Attr("node")
	var ids []string
	for _, it := range op.Elements() {
		if it.Local == "item" && it.Attr("id") != "" {
			ids = append(ids, it.Attr("id"))
		}
	}
	if node == "" || len(ids) == 0 {
		srv.pepError(st, stanza.BadRequest, "item-required")
		return
	}
	if srv.avatarNodeReadOnly(owner, node) {
		srv.replyError(st, stanza.NotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	cfg, found, err := srv.pepRemove(ctx, owner, node, ids)
	if !found && err == nil {
		srv.replyError(st, stanza.ItemNotFound)
		return
	}
	srv.pepDone(st, err)
	if err != nil {
		return
	}
	if op.Attr("notify") == "true" || op.Attr("notify") == "1" {
		srv.notify(owner, cfg, retractEvent(node, ids...))
	}
	srv.pepChanged(owner, node)
}

// pepDisco adds the PEP identity and features to an account's disco#info.
func pepDisco(q *xmlstream.Element) {
	q.Add(xmlstream.NewElement(nsDiscoInfo, "identity", "category", "pubsub", "type", "pep"))
	for _, f := range pepFeatures {
		q.Add(xmlstream.NewElement(nsDiscoInfo, "feature", "var", f))
	}
}

// pepDiscoItems lists the nodes the requester may read.
func (srv *Server) pepDiscoItems(st *stanza.Stanza) *xmlstream.Element {
	q := xmlstream.NewElement(nsDiscoItems, "query")
	owner := st.To.Bare()
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	nodes, err := srv.pepNodes(ctx, owner)
	if err != nil {
		return q
	}
	var readers map[string]bool
	if !st.From.Bare().Equal(owner) {
		readers = srv.pepReaders(ctx, owner)
	}
	names := make([]string, 0, len(nodes))
	for k, n := range nodes {
		if !srv.omemoRefused(k) && srv.canRead(owner, n.Node, st.From, readers) {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	for _, k := range names {
		q.Add(xmlstream.NewElement(nsDiscoItems, "item", "jid", owner.String(), "node", k))
	}
	return q
}

// omemoRefused reports whether node holds OMEMO keys while
// chat_client.refuse_omemo is on: such nodes are neither served nor sent.
func (srv *Server) omemoRefused(node string) bool {
	return isOMEMONode(node) && srv.Config.Load().ChatClient.RefuseOMEMO
}

// omemoMessageRefused reports whether st is an OMEMO-encrypted message while
// chat_client.refuse_omemo is on. Refusing key nodes stops new sessions;
// this also stops clients that fetched keys before the switch was turned
// on. A byte search comes first, so other messages are not parsed.
func (srv *Server) omemoMessageRefused(st *stanza.Stanza) bool {
	if !srv.Config.Load().ChatClient.RefuseOMEMO {
		return false
	}
	if !bytes.Contains(st.Raw, []byte("eu.siacs.conversations.axolotl")) && !bytes.Contains(st.Raw, []byte("urn:xmpp:omemo:")) {
		return false
	}
	e, err := xmlstream.ParseElement(st.Raw, xmlstream.NSClient, nil)
	if err != nil {
		return true // names an OMEMO namespace but does not parse: refuse
	}
	return e.Child("eu.siacs.conversations.axolotl", "encrypted") != nil || e.Child("urn:xmpp:omemo:2", "encrypted") != nil
}

// isOMEMONode reports whether a PEP node holds OMEMO keys: device lists and
// bundles of OMEMO 0.3 (eu.siacs.conversations.axolotl) and OMEMO 2.
func isOMEMONode(node string) bool {
	return strings.HasPrefix(node, "eu.siacs.conversations.axolotl.") ||
		strings.HasPrefix(node, "urn:xmpp:omemo:")
}
