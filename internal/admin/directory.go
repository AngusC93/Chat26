package admin

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"xmppd/internal/directory"
)

// DirectorySync is the LDAP provisioning sync as the admin API sees it.
type DirectorySync interface {
	Status() directory.Status
	Trigger(full bool)
}

type directoryGroup struct {
	Name    string `json:"name"`
	DN      string `json:"dn"`
	Members int    `json:"members"`
	Shared  bool   `json:"shared"`
	// Clearance is the marking members are cleared for (security labels).
	Clearance string `json:"clearance,omitempty"`
}

type directoryResponse struct {
	Configured bool             `json:"configured"`
	Status     directory.Status `json:"status"`
	MaxShared  int              `json:"shared_group_max_size"`
	Interval   string           `json:"sync_interval"`
	Groups     []directoryGroup `json:"groups"`
}

func (s *Server) getDirectory(w http.ResponseWriter, r *http.Request, p *Principal) error {
	cfg := s.Config.Load().LDAP
	resp := directoryResponse{Configured: len(cfg.URLs) > 0, MaxShared: cfg.SharedGroupMaxSize,
		Interval: time.Duration(cfg.SyncInterval).String(), Groups: []directoryGroup{}}
	if s.Directory != nil {
		resp.Status = s.Directory.Status()
	}
	if resp.Status.Oversized == nil {
		resp.Status.Oversized = []string{}
	}
	if s.DirectoryData != nil {
		labels := s.Config.Load().Labels
		if snap := s.DirectoryData.Load(); snap != nil {
			for _, g := range snap.Groups {
				dg := directoryGroup{Name: g.Name, DN: g.DN, Members: len(g.Members), Shared: g.Shared}
				if r := labels.Rank(labels.ClearanceGroups[g.Name]); labels.Enabled && r >= 0 {
					dg.Clearance = labels.Labels[r].Marking
				}
				resp.Groups = append(resp.Groups, dg)
			}
		}
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

// syncDirectory starts a sync; it runs in the background.
func (s *Server) syncDirectory(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var body struct {
		Full bool `json:"full"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil && err != io.EOF {
		return &apiError{Status: http.StatusBadRequest, Title: "Invalid request body", Detail: err.Error()}
	}
	if s.Directory == nil || len(s.Config.Load().LDAP.URLs) == 0 {
		return &apiError{Status: http.StatusConflict, Title: "LDAP is not configured"}
	}
	s.Directory.Trigger(body.Full)
	_ = s.audit.Record(r.Context(), p.actor(), "directory.sync", "", map[string]any{"full": body.Full})
	w.WriteHeader(http.StatusAccepted)
	return nil
}
