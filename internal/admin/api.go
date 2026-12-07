package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"xmppd/internal/config"
	"xmppd/internal/storage"
)

// --- me ---

type meResponse struct {
	Subject string `json:"subject"`
	Name    string `json:"name"`
	Email   string `json:"email,omitempty"`
	Role    string `json:"role"`
}

func (s *Server) getMe(w http.ResponseWriter, r *http.Request, p *Principal) error {
	writeJSON(w, http.StatusOK, meResponse{Subject: p.Subject, Name: p.Name, Email: p.Email, Role: p.Role.String()})
	return nil
}

// --- configuration ---

type configResponse struct {
	Version int64           `json:"version"`
	Config  *config.Runtime `json:"config"` // secrets redacted
	// PendingRestart lists restart-only settings whose active value differs
	// from what the running process started with.
	PendingRestart []string `json:"pending_restart"`
}

func (s *Server) writeConfig(w http.ResponseWriter, snap *config.Snapshot) {
	w.Header().Set("ETag", etag(snap.Version))
	writeJSON(w, http.StatusOK, configResponse{Version: snap.Version, Config: snap.Runtime.Redacted(), PendingRestart: nonNil(snap.PendingRestart)})
}

func (s *Server) getConfig(w http.ResponseWriter, r *http.Request, p *Principal) error {
	s.writeConfig(w, s.Config.Load())
	return nil
}

func (s *Server) getSchema(w http.ResponseWriter, r *http.Request, p *Principal) error {
	w.Header().Set("Cache-Control", "private, max-age=300")
	writeJSON(w, http.StatusOK, config.Schema())
	return nil
}

type configRequest struct {
	Config  *config.Runtime `json:"config"`
	Comment string          `json:"comment"`
}

// candidate decodes a proposed configuration and resolves its secrets
// against the active one.
func (s *Server) candidate(r *http.Request) (*config.Runtime, string, error) {
	var req configRequest
	if err := readJSON(r, &req); err != nil {
		return nil, "", err
	}
	if req.Config == nil {
		return nil, "", errBadRequest("config is required")
	}
	if len(req.Comment) > 500 {
		return nil, "", errBadRequest("comment is longer than 500 characters")
	}
	if err := req.Config.ResolveSecrets(s.Config.Load().Runtime, s.Sealer); err != nil {
		return nil, "", err
	}
	return req.Config, strings.TrimSpace(req.Comment), nil
}

type previewResponse struct {
	Changes        []config.Change `json:"changes"`
	Errors         []fieldError    `json:"errors"`
	PendingRestart []string        `json:"pending_restart"` // after saving
}

// previewConfig validates a proposed configuration and diffs it against the
// active one, without saving.
func (s *Server) previewConfig(w http.ResponseWriter, r *http.Request, p *Principal) error {
	rt, _, err := s.candidate(r)
	if err != nil {
		return err
	}
	resp := previewResponse{Changes: nonNil(config.Diff(s.Config.Load().Runtime, rt)), Errors: []fieldError{},
		PendingRestart: nonNil(config.RestartRequired(s.Config.Started(), rt))}
	if err := rt.Validate(); err != nil {
		resp.Errors = errInvalid(err).(*apiError).Errors
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

func (s *Server) putConfig(w http.ResponseWriter, r *http.Request, p *Principal) error {
	ifMatch, err := requireIfMatch(r)
	if err != nil {
		return err
	}
	rt, comment, err := s.candidate(r)
	if err != nil {
		return err
	}
	if err := rt.Validate(); err != nil {
		return errInvalid(err)
	}
	if len(config.Diff(s.Config.Load().Runtime, rt)) == 0 {
		return &apiError{Status: http.StatusUnprocessableEntity, Title: "Nothing to save", Detail: "the configuration is unchanged"}
	}
	id, err := s.Store.Put(r.Context(), rt, ifMatch, p.actor(), comment)
	if err != nil {
		return storeErr(err)
	}
	return s.applyAndRespond(w, id, rt)
}

func (s *Server) activateVersion(w http.ResponseWriter, r *http.Request, p *Principal) error {
	to, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return errBadRequest("version id must be a number")
	}
	ifMatch, err := requireIfMatch(r)
	if err != nil {
		return err
	}
	id, err := s.Store.Rollback(r.Context(), to, ifMatch, p.actor())
	if err != nil {
		return storeErr(err)
	}
	rt, err := s.Store.Get(r.Context(), id)
	if err != nil {
		return err
	}
	return s.applyAndRespond(w, id, rt)
}

// applyAndRespond publishes a stored version at once, so the caller reads its
// own write; the database notification for the same version is then ignored.
func (s *Server) applyAndRespond(w http.ResponseWriter, id int64, rt *config.Runtime) error {
	if _, err := s.Config.Apply(id, rt); err != nil && !errors.Is(err, config.ErrStale) {
		return err
	}
	s.writeConfig(w, s.Config.Load())
	return nil
}

func storeErr(err error) error {
	switch {
	case errors.Is(err, storage.ErrConflict):
		return &apiError{Status: http.StatusPreconditionFailed, Title: "The configuration was changed by someone else",
			Detail: "reload to see the latest version, then make your change again"}
	case errors.Is(err, storage.ErrNotFound):
		return &apiError{Status: http.StatusNotFound, Title: "No such version"}
	}
	var ie *storage.InvalidConfigError
	if errors.As(err, &ie) {
		return errInvalid(ie.Err) // e.g. rolling back to a version that today's rules reject
	}
	return err
}

func requireIfMatch(r *http.Request) (int64, error) {
	h := r.Header.Get("If-Match")
	if h == "" {
		return 0, &apiError{Status: http.StatusPreconditionRequired, Title: "If-Match is required",
			Detail: "send the version you edited, from the ETag of GET /api/v1/config"}
	}
	v, err := strconv.ParseInt(strings.Trim(strings.TrimPrefix(h, "W/"), `"`), 10, 64)
	if err != nil {
		return 0, errBadRequest("If-Match must be a version ETag such as \"12\"")
	}
	return v, nil
}

func etag(v int64) string { return `"` + strconv.FormatInt(v, 10) + `"` }

type versionInfo struct {
	ID         int64     `json:"id"`
	Author     string    `json:"author"`
	AuthorName string    `json:"author_name"`
	Comment    string    `json:"comment"`
	BasedOn    *int64    `json:"based_on"`
	CreatedAt  time.Time `json:"created_at"`
	Active     bool      `json:"active"`
}

func toVersionInfo(v storage.VersionInfo) versionInfo {
	return versionInfo{ID: v.ID, Author: v.Author, AuthorName: cmpOr(v.AuthorName, v.Author), Comment: v.Comment,
		BasedOn: v.BasedOn, CreatedAt: v.CreatedAt, Active: v.Active}
}

func (s *Server) listVersions(w http.ResponseWriter, r *http.Request, p *Principal) error {
	limit, before, err := paging(r)
	if err != nil {
		return err
	}
	vs, err := s.Store.List(r.Context(), limit, before)
	if err != nil {
		return err
	}
	out := struct {
		Versions []versionInfo `json:"versions"`
	}{Versions: []versionInfo{}}
	for _, v := range vs {
		out.Versions = append(out.Versions, toVersionInfo(v))
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

type versionDetail struct {
	versionInfo
	Config *config.Runtime `json:"config"`
	// Changes from the version this one was based on (empty for the first).
	Changes []config.Change `json:"changes"`
}

func (s *Server) getVersion(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return errBadRequest("version id must be a number")
	}
	v, rt, err := s.Store.Version(r.Context(), id)
	if err != nil {
		return storeErr(err)
	}
	d := versionDetail{versionInfo: toVersionInfo(*v), Changes: []config.Change{}}
	if v.BasedOn != nil {
		if prev, err := s.Store.Get(r.Context(), *v.BasedOn); err == nil {
			d.Changes = nonNil(config.Diff(prev, rt))
		}
	}
	rt.RedactSecrets()
	d.Config = rt
	writeJSON(w, http.StatusOK, d)
	return nil
}

func paging(r *http.Request) (limit int, before int64, err error) {
	q := r.URL.Query()
	if v := q.Get("limit"); v != "" {
		if limit, err = strconv.Atoi(v); err != nil || limit < 1 || limit > 200 {
			return 0, 0, errBadRequest("limit must be 1 to 200")
		}
	}
	if v := q.Get("before"); v != "" {
		if before, err = strconv.ParseInt(v, 10, 64); err != nil || before < 0 {
			return 0, 0, errBadRequest("before must be an id")
		}
	}
	return limit, before, nil
}

// --- audit ---

type auditEntry struct {
	ID        int64           `json:"id"`
	At        time.Time       `json:"at"`
	Actor     string          `json:"actor"`
	ActorName string          `json:"actor_name"`
	IP        string          `json:"ip,omitempty"`
	Host      string          `json:"host,omitempty"` // the xmppd host that wrote it
	Action    string          `json:"action"`
	Target    string          `json:"target"`
	Changes   []config.Change `json:"changes,omitempty"` // configuration actions
	Details   json.RawMessage `json:"details,omitempty"` // other actions
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request, p *Principal) error {
	limit, before, err := paging(r)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	es, err := s.audit.List(r.Context(), storage.AuditFilter{Before: before, Limit: limit, Actor: q.Get("actor"), Action: q.Get("action")})
	if err != nil {
		return err
	}
	out := struct {
		Entries []auditEntry `json:"entries"`
	}{Entries: []auditEntry{}}
	for _, e := range es {
		ae := auditEntry{ID: e.ID, At: e.At, Actor: e.Actor, ActorName: cmpOr(e.ActorName, e.Actor), Action: e.Action, Target: e.Target, Host: e.Host}
		if e.IP.IsValid() {
			ae.IP = e.IP.String()
		}
		if strings.HasPrefix(e.Action, "config.") {
			// Stored documents hold secret ciphertext: show only the diff.
			before, after := &config.Runtime{}, &config.Runtime{}
			if e.Before != nil {
				_ = json.Unmarshal(e.Before, before)
			}
			_ = json.Unmarshal(e.After, after)
			ae.Changes = config.Diff(before, after)
		} else if len(e.After) > 0 {
			ae.Details = e.After
		}
		out.Entries = append(out.Entries, ae)
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// --- certificates ---

type certInfo struct {
	Names    []string  `json:"names"`
	Issuer   string    `json:"issuer"`
	NotAfter time.Time `json:"not_after"`
	File     string    `json:"file"`
	DaysLeft int       `json:"days_left"`
}

func (s *Server) certInfos() []certInfo {
	out := []certInfo{}
	if s.Certs == nil {
		return out
	}
	for _, c := range s.Certs.Info() {
		out = append(out, certInfo{Names: c.Names, Issuer: c.Issuer, NotAfter: c.NotAfter, File: c.CertFile,
			DaysLeft: int(time.Until(c.NotAfter).Hours() / 24)})
	}
	return out
}

func (s *Server) listCertificates(w http.ResponseWriter, r *http.Request, p *Principal) error {
	writeJSON(w, http.StatusOK, struct {
		Certificates []certInfo `json:"certificates"`
	}{s.certInfos()})
	return nil
}

func (s *Server) reloadCertificates(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if s.Certs == nil {
		return &apiError{Status: http.StatusNotFound, Title: "No certificates are configured"}
	}
	err := s.Certs.Reload()
	result := map[string]string{"result": "reloaded"}
	if err != nil {
		result = map[string]string{"result": "failed", "error": err.Error()}
	}
	_ = s.audit.Record(r.Context(), p.actor(), "certificates.reload", "", result)
	if err != nil {
		return &apiError{Status: http.StatusUnprocessableEntity, Title: "Certificates were not reloaded; the current ones stay in use",
			Detail: err.Error()}
	}
	return s.listCertificates(w, r, p)
}

// --- LDAP ---

// testLDAP checks directory settings: the body's ldap section if given
// (secrets resolved against the active config), else the active settings.
func (s *Server) testLDAP(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var req struct {
		LDAP *config.LDAPConfig `json:"ldap"`
	}
	if r.ContentLength != 0 {
		if err := readJSON(r, &req); err != nil {
			return err
		}
	}
	active := s.Config.Load().Runtime
	cfg := active.LDAP
	if req.LDAP != nil {
		rt := *active
		rt.LDAP = *req.LDAP
		if err := rt.ResolveSecrets(active, s.Sealer); err != nil {
			return err
		}
		cfg = rt.LDAP
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	start := time.Now()
	err := s.LDAP.TestConfig(ctx, cfg)
	resp := map[string]any{"ok": err == nil, "duration_ms": time.Since(start).Milliseconds()}
	if err != nil {
		resp["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
