package admin

import (
	"net/http"

	"xmppd/internal/licence"
)

// getLicence reports the installed licence and how it stands.
func (s *Server) getLicence(w http.ResponseWriter, r *http.Request, _ *Principal) error {
	if s.Licence == nil {
		writeJSON(w, http.StatusOK, licence.Status{State: licence.Valid})
		return nil
	}
	writeJSON(w, http.StatusOK, s.Licence.Status())
	return nil
}
