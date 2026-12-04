package admin

import (
	"net/http"

	"xmppd/internal/s2s"
)

// Federation is the server-to-server service as the admin API sees it.
type Federation interface {
	Links() []s2s.Link
	Disconnect(id string) bool
	Summary() s2s.Summary
}

type federationPolicy struct {
	Enabled           bool              `json:"enabled"`
	AllowDomains      []string          `json:"allow_domains"`
	DenyDomains       []string          `json:"deny_domains"`
	RequireValidCerts []string          `json:"require_valid_certs"`
	DialbackFallback  bool              `json:"dialback_fallback"`
	StaticRoutes      map[string]string `json:"static_routes"`
}

type federationResponse struct {
	Policy    federationPolicy `json:"policy"`
	Listeners struct {
		S2S          string `json:"s2s"`
		S2SDirectTLS string `json:"s2s_direct_tls"`
	} `json:"listeners"`
	Summary s2s.Summary `json:"summary"`
	Links   []s2s.Link  `json:"links"`
}

func (s *Server) getFederation(w http.ResponseWriter, r *http.Request, p *Principal) error {
	f := s.Config.Load().Federation
	resp := federationResponse{
		Policy: federationPolicy{Enabled: f.Enabled, AllowDomains: nonNil(f.AllowDomains), DenyDomains: nonNil(f.DenyDomains),
			RequireValidCerts: nonNil(f.RequireValidCerts), DialbackFallback: f.DialbackFallback, StaticRoutes: f.StaticRoutes},
		Links: []s2s.Link{},
	}
	if resp.Policy.StaticRoutes == nil {
		resp.Policy.StaticRoutes = map[string]string{}
	}
	ls := s.Config.Started().Server.Listeners
	resp.Listeners.S2S, resp.Listeners.S2SDirectTLS = ls.S2S, ls.S2SDirectTLS
	if s.Federation != nil {
		resp.Summary = s.Federation.Summary()
		resp.Links = s.Federation.Links()
	} else {
		resp.Summary.TLSFailures = map[string]uint64{}
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

// disconnectLink closes one server-to-server connection. The remote server
// may reconnect; to keep it out, block its domain in the configuration.
func (s *Server) disconnectLink(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	var link *s2s.Link
	if s.Federation != nil {
		for _, l := range s.Federation.Links() {
			if l.ID == id {
				link = &l
				break
			}
		}
	}
	if link == nil || !s.Federation.Disconnect(id) {
		return &apiError{Status: http.StatusNotFound, Title: "No such server connection", Detail: "it may already have closed"}
	}
	_ = s.audit.Record(r.Context(), p.actor(), "federation.disconnect", link.Remote, map[string]any{
		"direction": link.Direction, "local": link.Local, "remote": link.Remote, "addr": link.Addr,
	})
	w.WriteHeader(http.StatusNoContent)
	return nil
}
