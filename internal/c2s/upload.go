package c2s

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"xmppd/internal/stanza"
	"xmppd/internal/upload"
	"xmppd/internal/xmlstream"
)

// HTTP upload (XEP-0363) is offered by upload.<domain> for each served
// domain, while file transfer is on.

const uploadPrefix = "upload."

// nsUploadAuth is the download ticket request for marked files: an IQ get
// to the upload service, <download xmlns='urn:xmppd:upload:auth:0'
// url='…'/>, answered with the same element carrying a URL with a ticket.
const nsUploadAuth = "urn:xmppd:upload:auth:0"

// uploadHost reports whether domain is the upload service of a served domain.
func (srv *Server) uploadHost(domain string) bool {
	base, ok := strings.CutPrefix(domain, uploadPrefix)
	return ok && srv.Upload != nil && srv.servesDomain(base)
}

// uploadItem lists the upload service in the domain's disco#items.
func (srv *Server) uploadItem(domain string) *xmlstream.Element {
	if srv.Upload == nil || !srv.Upload.Enabled() {
		return nil
	}
	return xmlstream.NewElement(nsDiscoItems, "item", "jid", uploadPrefix+domain, "name", "HTTP File Upload")
}

func (srv *Server) uploadIQ(st *stanza.Stanza) {
	if st.Type != "get" {
		srv.replyError(st, stanza.ServiceUnavailable)
		return
	}
	e, child := srv.parseIQ(st)
	if child == nil {
		return
	}
	_ = e
	ft := srv.Config.Load().FileTransfer
	switch {
	case child.Space == nsDiscoInfo:
		if !ft.Enabled {
			srv.replyErrorText(st, stanza.ServiceUnavailable, upload.Disabled)
			return
		}
		form := xmlstream.NewElement(nsDataForm, "x", "type", "result").Add(
			xmlstream.NewElement(nsDataForm, "field", "var", "FORM_TYPE", "type", "hidden").Add(xmlstream.NewElement(nsDataForm, "value").AddText(upload.NS)),
			xmlstream.NewElement(nsDataForm, "field", "var", "max-file-size").Add(xmlstream.NewElement(nsDataForm, "value").AddText(strconv.FormatInt(ft.MaxFileBytes, 10))))
		q := xmlstream.NewElement(nsDiscoInfo, "query").Add(
			xmlstream.NewElement(nsDiscoInfo, "identity", "category", "store", "type", "file", "name", "HTTP File Upload"),
			xmlstream.NewElement(nsDiscoInfo, "feature", "var", upload.NS),
			xmlstream.NewElement(nsDiscoInfo, "feature", "var", nsDiscoInfo),
			form)
		if srv.labels().ProtectDownloads() {
			q.Add(xmlstream.NewElement(nsDiscoInfo, "feature", "var", nsUploadAuth))
		}
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, q))
	case child.Space == nsDiscoItems:
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, xmlstream.NewElement(nsDiscoItems, "query")))
	case child.Space == upload.NS && child.Local == "request":
		if !srv.servesDomain(st.From.Domain()) || st.From.Local() == "" {
			srv.replyError(st, stanza.Forbidden) // only this server's users
			return
		}
		size, err := strconv.ParseInt(child.Attr("size"), 10, 64)
		if err != nil || child.Attr("filename") == "" {
			srv.replyError(st, stanza.BadRequest)
			return
		}
		// The file's marking (XEP-0258 label in the request), or the default.
		p := srv.labels()
		rank, err := p.ElementRank(child)
		if err != nil {
			srv.replyErrorText(st, stanza.BadRequest, "Security label refused: "+err.Error())
			return
		}
		if !p.Cleared(st.From.Bare(), rank) {
			srv.replyErrorText(st, stanza.NotAllowed, "You are not cleared to send "+p.Marking(rank)+" information")
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
		defer cancel()
		slot, err := srv.Upload.RequestSlot(ctx, st.From.Bare().String(), child.Attr("filename"), size, child.Attr("content-type"), p.ID(rank))
		var se *upload.SlotError
		switch {
		case errors.As(err, &se):
			var app *xmlstream.Element
			if se.MaxSize > 0 {
				app = xmlstream.NewElement(upload.NS, "file-too-large").Add(
					xmlstream.NewElement(upload.NS, "max-file-size").AddText(strconv.FormatInt(se.MaxSize, 10)))
			}
			srv.replyErrorApp(st, se.Condition, se.Text, app)
		case err != nil:
			srv.Log.Error("upload slot", "err", err)
			srv.replyError(st, stanza.InternalServerError)
		default:
			res := xmlstream.NewElement(upload.NS, "slot").Add(
				xmlstream.NewElement(upload.NS, "put", "url", slot.PutURL),
				xmlstream.NewElement(upload.NS, "get", "url", slot.GetURL))
			srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, res))
		}
	case child.Space == nsUploadAuth && child.Local == "download":
		srv.downloadTicket(st, child)
	default:
		srv.replyError(st, stanza.ServiceUnavailable)
	}
}

// downloadTicket answers a ticket request: the user must be one of this
// server's, and cleared for the file's marking unless they uploaded it.
func (srv *Server) downloadTicket(st *stanza.Stanza, child *xmlstream.Element) {
	user := st.From.Bare()
	if !srv.servesDomain(user.Domain()) || user.Local() == "" {
		srv.replyError(st, stanza.Forbidden)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	link := child.Attr("url")
	f, ok, err := srv.Upload.Lookup(ctx, link)
	switch {
	case err != nil:
		srv.Log.Error("download ticket", "err", err)
		srv.replyError(st, stanza.InternalServerError)
		return
	case !ok:
		srv.replyError(st, stanza.ItemNotFound)
		return
	}
	p := srv.labels()
	if rank := p.IDRank(f.Label); f.Owner != user.String() && !p.Cleared(user, rank) {
		srv.Log.Info("download ticket refused", "user", user.String(), "file", f.ID, "label", f.Label)
		srv.replyErrorText(st, stanza.Forbidden, p.RefusalText(rank))
		return
	}
	res := xmlstream.NewElement(nsUploadAuth, "download", "url", srv.Upload.Ticket(link, f.ID, user.String()))
	srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, res))
}

func (srv *Server) replyErrorText(st *stanza.Stanza, cond, text string) {
	srv.replyErrorApp(st, cond, text, nil)
}

// replyErrorApp sends an error with optional text and application element.
func (srv *Server) replyErrorApp(st *stanza.Stanza, cond, text string, app *xmlstream.Element) {
	if st.Type == "error" || st.Type == "result" {
		return
	}
	e := xmlstream.NewElement(xmlstream.NSClient, st.Name, "type", "error", "from", st.To.String(), "to", st.From.String())
	if st.ID != "" {
		e.SetAttr("id", st.ID)
	}
	er := xmlstream.NewElement(xmlstream.NSClient, "error", "type", stanza.ErrorType(cond)).
		Add(xmlstream.NewElement("urn:ietf:params:xml:ns:xmpp-stanzas", cond))
	if text != "" {
		er.Add(xmlstream.NewElement("urn:ietf:params:xml:ns:xmpp-stanzas", "text").AddText(text))
	}
	if app != nil {
		er.Add(app)
	}
	srv.Router.DeliverTo(st.From, stanza.FromElement(e.Add(er)))
}
