// Package admin serves the admin API and the embedded admin UI on a separate
// listener (by default on loopback). Browsers sign in with OIDC through the
// server (backend for frontend); automation uses OIDC bearer tokens.
//
// The API contract is api/openapi.yaml.
package admin

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
	"xmppd/internal/directory"

	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/certs"
	"xmppd/internal/config"
	"xmppd/internal/licence"
	"xmppd/internal/limits"
	"xmppd/internal/reports"
	"xmppd/internal/storage"
)

// LDAPTester checks directory settings before they are saved.
type LDAPTester interface {
	TestConfig(ctx context.Context, cfg config.LDAPConfig) error
}

// Options wires the admin server to the rest of the process.
type Options struct {
	Boot     *config.Bootstrap
	Config   *config.Holder
	Store    *storage.ConfigStore
	Audit    *storage.AuditStore
	Sessions *storage.AdminSessionStore
	Sealer   *config.Sealer
	Pool     *pgxpool.Pool // for health checks; may be nil in tests
	Certs    *certs.Store  // the XMPP certificates, for the certificates view
	LDAP     LDAPTester
	// Federation is the server-to-server service; nil when it is not running.
	Federation Federation
	// Directory is the LDAP provisioning sync, and DirectoryData its data; nil in tests.
	Directory     DirectorySync
	DirectoryData *directory.Directory
	// Rooms is the group chat service; nil in tests.
	Rooms Rooms
	// XMPP is the client service, Bans its ban list and Reports the abuse
	// reports users file; nil when not running.
	XMPP    XMPP
	Bans    *limits.Bans
	Reports reports.Store
	Stats   *Collector
	// Licence is the installed licence; nil in tests.
	Licence *licence.Manager
	Log     *slog.Logger
	// UI is the built admin UI. Nil serves a page explaining how to build it.
	UI fs.FS
}

// Server is the admin API and UI.
type Server struct {
	Options
	log      *slog.Logger
	oidc     *oidcAuth
	audit    *storage.AuditStore
	reads    readSeen
	sessions *storage.AdminSessionStore
	ui       *uiHandler

	breakGlassFails failLimiter
	metricsToken    string // from admin.metrics_token_file; empty: sign-in needed
}

// New builds the admin server. ctx bounds background work such as fetching
// the IdP's signing keys.
func New(ctx context.Context, o Options) (*Server, error) {
	s := &Server{Options: o, log: o.Log.With("component", "admin"), audit: o.Audit, sessions: o.Sessions}
	var err error
	if s.oidc, err = newOIDCAuth(ctx, o.Boot); err != nil {
		return nil, err
	}
	if s.ui, err = newUIHandler(o.UI); err != nil {
		return nil, err
	}
	if f := o.Boot.Admin.MetricsTokenFile; f != "" {
		if s.metricsToken, err = config.ReadSecretFile(f); err != nil {
			return nil, fmt.Errorf("admin.metrics_token_file: %w", err)
		}
	}
	return s, nil
}

// Handler returns the HTTP handler for the admin listener.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/login", s.handleLogin)
	mux.HandleFunc("GET /auth/callback", s.handleCallback)
	mux.HandleFunc("POST /auth/logout", s.handleLogout)
	if s.Boot.BreakGlass.Enabled {
		mux.HandleFunc("GET /auth/break-glass", s.handleBreakGlassPage)
		mux.HandleFunc("POST /auth/break-glass", s.handleBreakGlass)
	} else {
		mux.HandleFunc("/auth/break-glass", http.NotFound) // not the UI's fallback page
	}

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /readyz", s.handleReady)
	mux.Handle("GET /metrics", s.metricsGuard(http.HandlerFunc(s.handleMetrics)))

	for _, rt := range s.routes() {
		mux.Handle(rt.method+" "+rt.path, s.guard(rt.min, rt.h))
	}
	mux.Handle("/api/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, &apiError{Status: http.StatusNotFound, Title: "No such API endpoint"})
	}))
	mux.Handle("/", s.ui)

	// Reject cross-site state-changing requests (Sec-Fetch-Site / Origin).
	cop := http.NewCrossOriginProtection()
	return cop.Handler(mux)
}

type route struct {
	method, path string
	min          Role
	h            func(http.ResponseWriter, *http.Request, *Principal) error
}

// routes is the API, each with the least role allowed to call it. It must
// match api/openapi.yaml (TestOpenAPIMatchesRoutes).
func (s *Server) routes() []route {
	return []route{
		{"GET", "/api/v1/me", RoleViewer, s.getMe},
		{"GET", "/api/v1/config", RoleViewer, s.getConfig},
		{"PUT", "/api/v1/config", RoleAdmin, s.putConfig},
		{"POST", "/api/v1/config/preview", RoleAdmin, s.previewConfig},
		{"GET", "/api/v1/config/schema", RoleViewer, s.getSchema},
		{"GET", "/api/v1/config/versions", RoleViewer, s.listVersions},
		{"GET", "/api/v1/config/versions/{id}", RoleViewer, s.getVersion},
		{"POST", "/api/v1/config/versions/{id}/activate", RoleAdmin, s.activateVersion},
		{"GET", "/api/v1/audit", RoleOperator, s.listAudit},
		{"GET", "/api/v1/stats", RoleViewer, s.getStats},
		{"GET", "/api/v1/licence", RoleViewer, s.getLicence},
		{"GET", "/api/v1/stats/stream", RoleViewer, s.streamStats},
		{"GET", "/api/v1/health", RoleViewer, s.getHealth},
		{"GET", "/api/v1/certificates", RoleViewer, s.listCertificates},
		{"POST", "/api/v1/certificates/reload", RoleAdmin, s.reloadCertificates},
		{"POST", "/api/v1/ldap/test", RoleAdmin, s.testLDAP},
		{"GET", "/api/v1/directory", RoleViewer, s.getDirectory},
		{"POST", "/api/v1/directory/sync", RoleOperator, s.syncDirectory},
		{"GET", "/api/v1/federation", RoleViewer, s.getFederation},
		{"POST", "/api/v1/federation/links/{id}/disconnect", RoleOperator, s.disconnectLink},
		{"GET", "/api/v1/rooms", RoleViewer, s.listRooms},
		{"GET", "/api/v1/rooms/{jid}", RoleViewer, s.getRoom},
		{"DELETE", "/api/v1/rooms/{jid}", RoleOperator, s.destroyRoom},
		{"POST", "/api/v1/rooms/{jid}/occupants/{nick}/kick", RoleOperator, s.kickOccupant},
		{"GET", "/api/v1/sessions", RoleViewer, s.listSessions},
		{"DELETE", "/api/v1/sessions/{jid}", RoleOperator, s.kickSession},
		{"POST", "/api/v1/users/{jid}/sign-out", RoleOperator, s.signOutUser},
		{"GET", "/api/v1/bans", RoleViewer, s.listBans},
		{"POST", "/api/v1/bans", RoleOperator, s.addBan},
		{"DELETE", "/api/v1/bans/{id}", RoleOperator, s.removeBan},
		{"GET", "/api/v1/reports", RoleOperator, s.listReports},
		{"POST", "/api/v1/reports/{id}/resolve", RoleOperator, s.resolveReport},
		{"POST", "/api/v1/broadcast", RoleOperator, s.broadcast},
	}
}

// guard authenticates, authorises and runs an API handler.
func (s *Server) guard(min Role, h func(http.ResponseWriter, *http.Request, *Principal) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		p, err := s.authenticate(r)
		if err != nil {
			writeProblem(w, err)
			return
		}
		if !p.Bearer && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get(csrfHeader) != csrfValue {
			writeProblem(w, errForbidden("missing "+csrfHeader+" header"))
			return
		}
		if p.Role < min {
			writeProblem(w, errForbidden(fmt.Sprintf("this needs the %s role; you have %s", min, p.Role)))
			return
		}
		if err := h(w, r, p); err != nil {
			var ae *apiError
			if !errors.As(err, &ae) {
				s.log.Error("admin api", "method", r.Method, "path", r.URL.Path, "err", err)
			}
			writeProblem(w, err)
			return
		}
		s.auditRead(r, p)
	})
}

// ListenAndServe serves on boot.Admin.Listen until ctx ends.
func (s *Server) ListenAndServe(ctx context.Context) error {
	b := s.Boot.Admin
	hs := &http.Server{
		Addr: b.Listen, Handler: s.Handler(),
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		ErrorLog: slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	l, err := net.Listen("tcp", b.Listen)
	if err != nil {
		return fmt.Errorf("admin listener: %w", err)
	}
	if b.TLSCertFile != "" {
		cs, err := certs.NewStore([]certs.Source{{CertFile: b.TLSCertFile, KeyFile: b.TLSKeyFile}})
		if err != nil {
			l.Close()
			return fmt.Errorf("admin tls: %w", err)
		}
		hs.TLSConfig = cs.ServerConfig("h2", "http/1.1")
		l = tls.NewListener(l, hs.TLSConfig)
		s.log.Info("admin listening", "addr", l.Addr().String(), "url", "https://"+l.Addr().String()+"/")
	} else {
		host, _, _ := net.SplitHostPort(b.Listen)
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			l.Close()
			return errors.New("admin listener: tls_cert_file is required unless listening on loopback")
		}
		s.log.Warn("admin listening without TLS (loopback only)", "addr", l.Addr().String())
	}
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(l) }()
	go s.expireSessions(ctx)
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return hs.Shutdown(sctx)
	case err := <-errc:
		return err
	}
}

func (s *Server) expireSessions(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := s.sessions.DeleteExpired(ctx, sessionIdle); err != nil && ctx.Err() == nil {
				s.log.Warn("expiring admin sessions", "err", err)
			}
		}
	}
}

// --- errors and responses (RFC 9457 problem details) ---

type apiError struct {
	Status int          `json:"status"`
	Title  string       `json:"title"`
	Detail string       `json:"detail,omitempty"`
	Errors []fieldError `json:"errors,omitempty"`
}

type fieldError struct {
	Path    string `json:"path,omitempty"`
	Message string `json:"message"`
}

func (e *apiError) Error() string { return e.Title + ": " + e.Detail }

func errForbidden(detail string) error {
	return &apiError{Status: http.StatusForbidden, Title: "Forbidden", Detail: detail}
}

func errBadRequest(detail string) error {
	return &apiError{Status: http.StatusBadRequest, Title: "Bad request", Detail: detail}
}

// errInvalid turns a (joined) validation error into a 422 with one entry per
// problem, each split into its config path and message where possible.
func errInvalid(err error) error {
	var errs []error
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		errs = j.Unwrap()
	} else {
		errs = []error{err}
	}
	ae := &apiError{Status: http.StatusUnprocessableEntity, Title: "The configuration is not valid"}
	for _, e := range errs {
		msg := e.Error()
		path, rest, ok := strings.Cut(msg, ": ")
		if ok && path != "" && !strings.ContainsAny(path, " \"") {
			ae.Errors = append(ae.Errors, fieldError{Path: path, Message: rest})
		} else {
			ae.Errors = append(ae.Errors, fieldError{Message: msg})
		}
	}
	return ae
}

func writeProblem(w http.ResponseWriter, err error) {
	var ae *apiError
	if !errors.As(err, &ae) {
		ae = &apiError{Status: http.StatusInternalServerError, Title: "Internal error", Detail: "see the server log"}
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(ae.Status)
	_ = json.NewEncoder(w).Encode(ae)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// readJSON decodes a request body strictly: unknown fields are errors.
func readJSON(r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errBadRequest("invalid JSON: " + err.Error())
	}
	if dec.More() {
		return errBadRequest("invalid JSON: trailing data")
	}
	return nil
}

// setSecurityHeaders applies the UI's Content-Security-Policy. nonce allows
// the style elements Angular inserts at runtime.
func setSecurityHeaders(w http.ResponseWriter, nonce string) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'nonce-"+nonce+"'; "+
		"img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; "+
		"form-action 'self'; frame-ancestors 'none'")
	h.Set("X-Frame-Options", "DENY") // ISM-1424; frame-ancestors 'none' in current browsers
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), "+
		"bluetooth=(), hid=(), display-capture=(), interest-cohort=()")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Strict-Transport-Security", "max-age=31536000")
}
