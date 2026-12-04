package c2s

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"

	"xmppd/internal/jid"
	"xmppd/internal/pep"
	"xmppd/internal/stanza"
	"xmppd/internal/vcard"
	"xmppd/internal/xmlstream"
)

// Avatars (XEP-0084, XEP-0153, XEP-0398).
//
// A directory photo, when the LDAP mapping has one for the user, is the
// avatar and cannot be changed. Otherwise the user's PEP avatar is the
// source of truth: a vCard PHOTO a client sets is published there, vCard
// reads take PHOTO from it, and presence carries its hash.

const nsPEPVCardConversion = "urn:xmpp:pep-vcard-conversion:0"

// maxUserPhoto bounds an avatar set through the vCard.
const maxUserPhoto = vcard.MaxPhoto

// avatarHash returns the XEP-0153 hash of user's avatar. known is false
// when the server has no idea (no directory photo, no PEP metadata); hash
// is empty when the user has said they have none.
func (srv *Server) avatarHash(ctx context.Context, user jid.JID) (hash string, known bool) {
	if a := srv.dirAvatar(user); a != nil {
		return a.id, true
	}
	info, known := srv.pepAvatarInfo(ctx, user)
	if info == nil {
		return "", known
	}
	return info.Attr("id"), true
}

// pepAvatarInfo returns the <info/> of user's newest avatar metadata item.
// known is false when there is no metadata node or item.
func (srv *Server) pepAvatarInfo(ctx context.Context, user jid.JID) (info *xmlstream.Element, known bool) {
	acc, err := srv.pepLock(ctx, user.String())
	if err != nil {
		return nil, false
	}
	var payload []byte
	if n := acc.nodes[nodeAvatarMeta]; n != nil && len(n.Items) > 0 {
		payload = n.Items[len(n.Items)-1].Payload
	}
	acc.mu.Unlock()
	if payload == nil {
		return nil, false
	}
	meta, err := xmlstream.ParseElement(payload, "", nil)
	if err != nil {
		return nil, false
	}
	// The first <info/> is the one in PNG or another common format (XEP-0084 §4.2.1).
	if info := meta.Child(nodeAvatarMeta, "info"); info != nil && info.Attr("id") != "" {
		return info, true
	}
	return nil, true
}

// pepAvatarImage returns user's PEP avatar image, if its data is stored
// here (an <info/> with a url points elsewhere).
func (srv *Server) pepAvatarImage(ctx context.Context, user jid.JID) *vcard.Image {
	info, _ := srv.pepAvatarInfo(ctx, user)
	if info == nil {
		return nil
	}
	id := info.Attr("id")
	acc, err := srv.pepLock(ctx, user.String())
	if err != nil {
		return nil
	}
	var payload []byte
	if n := acc.nodes[nodeAvatarData]; n != nil {
		for _, it := range n.Items {
			if it.ID == id {
				payload = it.Payload
			}
		}
	}
	acc.mu.Unlock()
	if payload == nil {
		return nil
	}
	d, err := xmlstream.ParseElement(payload, "", nil)
	if err != nil {
		return nil
	}
	data, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(d.Text()), ""))
	if err != nil || len(data) == 0 {
		return nil
	}
	typ := info.Attr("type")
	if typ == "" {
		typ = http.DetectContentType(data)
	}
	return &vcard.Image{Type: typ, Data: data}
}

// withAvatarHash puts the XEP-0153 hash of the user's avatar in a presence
// the user sends, replacing what the client said (it may not know about a
// change another client made). With no known avatar, it leaves st alone.
func (srv *Server) withAvatarHash(st *stanza.Stanza, user jid.JID) *stanza.Stanza {
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	hash, known := srv.avatarHash(ctx, user)
	if !known {
		return st
	}
	e, err := xmlstream.ParseElement(st.Raw, xmlstream.NSClient, nil)
	if err != nil {
		return st
	}
	if x := e.Child(nsVCardUpdate, "x"); x != nil {
		if p := x.Child(nsVCardUpdate, "photo"); p != nil && p.Text() == hash && (hash != "" || len(p.Children) == 0) {
			return st // already right
		}
	}
	kids := e.Children[:0]
	for _, c := range e.Children {
		if c, ok := c.(*xmlstream.Element); ok && c.Space == nsVCardUpdate {
			continue
		}
		kids = append(kids, c)
	}
	e.Children = kids
	photo := xmlstream.NewElement(nsVCardUpdate, "photo")
	if hash != "" {
		photo.AddText(hash)
	}
	e.Add(xmlstream.NewElement(nsVCardUpdate, "x").Add(photo))
	out := stanza.FromElement(e)
	out.From, out.To = st.From, st.To
	return out
}

// avatarChanged re-sends the presence of each of user's available
// resources with the new hash, so contacts that use vCard avatars
// (XEP-0153) fetch the new one.
func (srv *Server) avatarChanged(user jid.JID) {
	for _, r := range srv.Router.Table.Resources(user) {
		ss, ok := r.(*session)
		if !ok || !ss.available.Load() {
			continue
		}
		p := ss.lastPresence.Load()
		if p == nil {
			continue
		}
		np := srv.withAvatarHash(p, user)
		if bytes.Equal(np.Raw, p.Raw) {
			continue
		}
		if !ss.lastPresence.CompareAndSwap(p, np) {
			continue // the client sent a new presence meanwhile; it has the hash
		}
		ss.broadcastOwn(np, true)
		ss.presenceToContacts(np, false)
		ss.directedMu.Lock()
		targets := make([]jid.JID, 0, len(ss.directed))
		for _, to := range ss.directed {
			targets = append(targets, to)
		}
		ss.directedMu.Unlock()
		for _, to := range targets {
			srv.Router.Route(withTo(np, to))
		}
	}
}

// vcardPhoto reads the PHOTO of a vCard a client set. present is false
// when there is no PHOTO; img is nil for an empty one, which removes the
// avatar (XEP-0153 §3.2).
func vcardPhoto(v *xmlstream.Element) (img *vcard.Image, present, ok bool) {
	p := v.Child(vcard.NS, "PHOTO")
	if p == nil {
		return nil, false, true
	}
	bin := p.Child(vcard.NS, "BINVAL")
	if bin == nil || strings.TrimSpace(bin.Text()) == "" {
		if p.Child(vcard.NS, "EXTVAL") != nil {
			return nil, false, true // a link elsewhere: leave the avatar alone
		}
		return nil, true, true
	}
	data, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(bin.Text()), ""))
	if err != nil || len(data) == 0 || len(data) > maxUserPhoto {
		return nil, true, false
	}
	typ := ""
	if t := p.Child(vcard.NS, "TYPE"); t != nil {
		typ = strings.TrimSpace(t.Text())
	}
	// Trust the declared type only for binary data the sniffer does not
	// recognise (HEIC, for one); text and other known types are refused.
	switch detected := http.DetectContentType(data); {
	case strings.HasPrefix(detected, "image/"):
		typ = detected
	case detected != "application/octet-stream" || !strings.HasPrefix(typ, "image/"):
		return nil, true, false
	}
	return &vcard.Image{Type: typ, Data: data}, true, true
}

// publishAvatar converts a vCard photo to the user's PEP avatar
// (XEP-0398 §4.3): the data item first, then the metadata pointing at it.
// A nil img publishes empty metadata, which means "no avatar".
func (srv *Server) publishAvatar(ctx context.Context, user jid.JID, img *vcard.Image) error {
	meta := xmlstream.NewElement(nodeAvatarMeta, "metadata")
	id := "none"
	if img != nil {
		sum := sha1.Sum(img.Data)
		id = hex.EncodeToString(sum[:])
		if info, _ := srv.pepAvatarInfo(ctx, user); info != nil && info.Attr("id") == id {
			return nil // unchanged
		}
		data := pep.Item{ID: id, Published: time.Now().UTC(),
			Payload: xmlstream.NewElement(nodeAvatarData, "data").AddText(base64.StdEncoding.EncodeToString(img.Data)).Append(nil, "")}
		cfg, err := srv.pepPut(ctx, user, pep.Node{Name: nodeAvatarData, Access: pep.AccessPresence, MaxItems: 1}, nil, data)
		if err != nil {
			return err
		}
		srv.notify(user, cfg, itemsEvent(nodeAvatarData, pepEventItem(data)))
		meta.Add(xmlstream.NewElement(nodeAvatarMeta, "info", "bytes", strconv.Itoa(len(img.Data)), "id", id, "type", img.Type))
	} else if info, known := srv.pepAvatarInfo(ctx, user); known && info == nil {
		return nil // already none
	}
	it := pep.Item{ID: id, Published: time.Now().UTC(), Payload: meta.Append(nil, "")}
	cfg, err := srv.pepPut(ctx, user, pep.Node{Name: nodeAvatarMeta, Access: pep.AccessPresence, MaxItems: 1}, nil, it)
	if err != nil {
		return err
	}
	srv.notify(user, cfg, itemsEvent(nodeAvatarMeta, pepEventItem(it)))
	srv.avatarChanged(user)
	return nil
}

// withoutPhoto returns v without its PHOTO elements.
func withoutPhoto(v *xmlstream.Element) *xmlstream.Element {
	out := xmlstream.NewElement(v.Space, v.Local)
	for _, c := range v.Children {
		if e, ok := c.(*xmlstream.Element); ok && e.Space == vcard.NS && e.Local == "PHOTO" {
			continue
		}
		out.Children = append(out.Children, c)
	}
	return out
}
