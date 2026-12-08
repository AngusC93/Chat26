// Package c2s implements client-to-server streams (RFC 6120, RFC 6121) over
// TCP (STARTTLS and Direct TLS, XEP-0368) and WebSocket (RFC 7395).
package c2s

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"hash/maphash"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"
	"xmppd/internal/directory"
	"xmppd/internal/fast"
	"xmppd/internal/jid"
	"xmppd/internal/mam"
	"xmppd/internal/muc"
	"xmppd/internal/offline"
	"xmppd/internal/pep"
	"xmppd/internal/reports"
	"xmppd/internal/stanza"
	"xmppd/internal/upload"
	"xmppd/internal/userdata"

	"xmppd/internal/auth"
	"xmppd/internal/certs"
	"xmppd/internal/chat"
	"xmppd/internal/component"
	"xmppd/internal/config"
	"xmppd/internal/licence"
	"xmppd/internal/limits"
	"xmppd/internal/obs"
	"xmppd/internal/relay"
	"xmppd/internal/roster"
	"xmppd/internal/router"
)

// Metrics are the c2s hot-path measurements.
type Metrics struct {
	// Ingress: from a stanza being decoded to it being queued for every recipient.
	Ingress obs.Histogram
	// Egress: from a stanza being queued to it being written to the socket.
	Egress   obs.Histogram
	Sessions obs.Gauge
	Logins   obs.Counter
	Failures obs.Counter
	// OfflineStored counts messages stored for offline users.
	OfflineStored obs.Counter
	// Resumed counts stream resumptions (XEP-0198).
	Resumed obs.Counter
	// PushSent counts push notifications sent to app servers (XEP-0357).
	PushSent obs.Counter
}

// Server accepts client connections.
type Server struct {
	Config *config.Holder
	// Sealer opens secrets in the runtime configuration (TURN shared secrets).
	Sealer *config.Sealer
	Certs  *certs.Store
	Auth   auth.Authenticator
	Roster roster.Store
	// UserData holds vCards and other per-account documents.
	UserData userdata.Store
	// OfflineStore keeps messages for users who are offline.
	OfflineStore offline.Store
	// PEP stores personal eventing nodes (XEP-0163).
	PEP pep.Store
	// Upload is the HTTP upload service; nil disables it.
	Upload *upload.Service
	// TransferFilter blocks peer-to-peer file transfer while transfer is off.
	TransferFilter *upload.Filter
	// MUC is the group chat service (conference.<domain>).
	MUC *muc.Service
	// MAM archives messages (XEP-0313) for users and rooms.
	MAM *mam.Writer
	// FAST stores fast reconnect tokens (XEP-0484); nil turns FAST off.
	FAST fast.Store
	// FASTKey makes token values from stored token IDs.
	FASTKey []byte
	// FASTPrevKey, during a secrets key rotation, is the previous key's:
	// tokens made with it are still accepted. New tokens use FASTKey.
	FASTPrevKey []byte
	// Chat serves the web chat client and its sign-in discovery on the
	// HTTPS listener; nil for neither.
	Chat *chat.Handler
	// Relay carries web client sessions to other servers; nil for none.
	Relay *relay.Service
	// Components are the external components (XEP-0114); nil for none.
	Components *component.Service
	// Bans refuses banned addresses and accounts.
	Bans *limits.Bans
	// Reports keeps spam and abuse reports (XEP-0377).
	Reports reports.Store
	// Audit, if set, records what XMPP administrators do (XEP-0133).
	Audit func(actor, action, target string, details map[string]any)
	// Directory is the synced LDAP data; nil without one (tests).
	Directory *directory.Directory
	Router    *router.Router
	Log       *slog.Logger
	// Licence, when set, decides who may sign in (docs/licensing.md).
	Licence *licence.Manager

	Metrics Metrics

	// NegotiationTimeout bounds the time from connect to resource binding.
	NegotiationTimeout time.Duration
	// SMAckTimeout is how long a client has to answer a stream management
	// ack request before its connection is treated as dead.
	SMAckTimeout time.Duration
	// PushInterval is the least time between two push notifications to one
	// registration.
	PushInterval time.Duration

	loginLimiter   limits.PerIP
	failures       failureCounts
	conns          limits.Conns
	locks          ownerLocks
	offlineFlushes sync.Map // bare JID -> struct{}: an offline flush is running
	blockLists     blockCache
	caps           capsCache
	pepData        pepCache
	seen           seenPresence
	avatars        sync.Map // localpart -> *avatar
	push           pushState
	oidc           oidcVerifiers
	mamCache       mamCache
	mu             sync.Mutex
	all            map[*session]struct{} // every session with a connection, for shutdown
	resumable      sync.Map              // stream management id -> *session
	wg             sync.WaitGroup
	closing        bool
}

// New wires a Server into r: it becomes r's handler for server- and
// account-addressed stanzas.
func New(cfg *config.Holder, cs *certs.Store, a auth.Authenticator, rs roster.Store, log *slog.Logger) *Server {
	s := &Server{Config: cfg, Certs: cs, Auth: a, Roster: rs, Log: log, UserData: userdata.NewMemory(), OfflineStore: offline.NewMemory(), PEP: pep.NewMemory(), NegotiationTimeout: 60 * time.Second,
		SMAckTimeout: 60 * time.Second, PushInterval: 10 * time.Second, all: map[*session]struct{}{}}
	s.locks.seed = maphash.MakeSeed()
	s.Router = &router.Router{Table: router.NewTable(), Local: s, IsLocal: s.isLocal, OnMessage: s.onMessageDelivered,
		OnPresence: s.onPresenceSeen}
	s.MAM = newMAMWriter(s)
	s.FAST, s.FASTKey = fast.NewMemory(), make([]byte, 32)
	s.Bans, s.Reports = &limits.Bans{Store: &limits.MemoryBans{}}, &reports.Memory{}
	rand.Read(s.FASTKey)
	s.Router.Archive = s.archiveIncoming
	s.Router.Check = s.labelCheck
	s.TransferFilter = &upload.Filter{Config: cfg}
	s.Router.Filter, s.Router.FilterText = s.TransferFilter.Block, upload.Disabled
	s.MUC = muc.New(cfg, s.Router, muc.NewMemory(), func(j jid.JID) bool { return j.Local() != "" && s.servesDomain(j.Domain()) }, log)
	s.MUC.MAM = s.MAM
	s.Router.Component = func(domain string) func(*stanza.Stanza) {
		if s.Components != nil {
			if h := s.Components.Handler(domain); h != nil {
				return h
			}
		}
		if s.MUC != nil && s.MUC.IsHost(domain) {
			return s.MUC.Handle
		}
		return nil
	}
	return s
}

func (s *Server) isLocal(domain string) bool {
	return s.servesDomain(domain) || s.uploadHost(domain) || (s.MUC != nil && s.MUC.IsHost(domain)) ||
		(s.Components != nil && s.Components.Serves(domain))
}

// servesDomain reports whether domain is one of the XMPP domains.
func (s *Server) servesDomain(domain string) bool {
	return slices.Contains(s.Config.Load().Server.Domains, domain)
}

// ServeTCP accepts connections on l until it is closed. directTLS selects
// XEP-0368 (TLS from the first byte) instead of STARTTLS.
func (s *Server) ServeTCP(l net.Listener, directTLS bool) error {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return err
		}
		go s.handleTCP(c, directTLS)
	}
}

// HTTPHandler serves WebSocket (/xmpp-websocket), XEP-0156 host-meta, file
// upload, the web chat client, and the relay to other servers.
func (s *Server) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /xmpp-websocket", s.serveWebSocket)
	mux.HandleFunc("GET /.well-known/host-meta", s.serveHostMeta)
	mux.HandleFunc("GET /.well-known/host-meta.json", s.serveHostMeta)
	if s.Upload != nil {
		mux.Handle("/upload/", s.Upload.Handler())
	}
	if s.Chat != nil {
		s.Chat.Register(mux)
	}
	if s.Relay != nil {
		if s.Relay.OriginAllowed == nil {
			s.Relay.OriginAllowed = s.originAllowed
		}
		if s.Relay.Admit == nil {
			s.Relay.Admit = s.relayAdmit
		}
		mux.Handle("GET "+relay.Path, s.Relay)
	}
	return baseHeaders(mux)
}

// permissionsPolicy turns off browser features no page here uses, so a
// compromised or framed page cannot ask for them.
const permissionsPolicy = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), " +
	"bluetooth=(), hid=(), display-capture=(), interest-cohort=()"

// baseHeaders sets the headers every HTTPS response needs, 404s included
// (ISM-1424; found by the ZAP baseline scan). Handlers add their own CSP.
func baseHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Permissions-Policy", permissionsPolicy)
		next.ServeHTTP(w, r)
	})
}

// ListenAndServe starts the listeners from the configuration the process
// started with and runs until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ls := s.Config.Started().Server.Listeners
	var closers []func()
	errc := make(chan error, 4)
	listen := func(addr string, directTLS bool) error {
		if addr == "" {
			return nil
		}
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		closers = append(closers, func() { l.Close() })
		s.Log.Info("listening", "addr", l.Addr().String(), "direct_tls", directTLS)
		go func() { errc <- s.ServeTCP(l, directTLS) }()
		return nil
	}
	defer func() {
		for _, c := range closers {
			c()
		}
	}()
	if err := listen(ls.C2S, false); err != nil {
		return err
	}
	if err := listen(ls.C2SDirectTLS, true); err != nil {
		return err
	}
	if ls.HTTPS != "" {
		hs := &http.Server{
			Addr:              ls.HTTPS,
			Handler:           s.HTTPHandler(),
			TLSConfig:         s.Certs.ServerConfig("http/1.1"), // WebSocket needs HTTP/1.1
			ReadHeaderTimeout: 10 * time.Second,
			ErrorLog:          slog.NewLogLogger(s.Log.Handler(), slog.LevelWarn),
		}
		l, err := net.Listen("tcp", ls.HTTPS)
		if err != nil {
			return err
		}
		s.Log.Info("listening", "addr", l.Addr().String(), "service", "https (websocket, host-meta)")
		closers = append(closers, func() {
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			hs.Shutdown(sctx)
		})
		go func() {
			if err := hs.Serve(tls.NewListener(l, hs.TLSConfig)); !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}()
	}
	select {
	case <-ctx.Done():
		s.Log.Info("shutting down", "sessions", s.Router.Table.Count())
		s.Shutdown(5 * time.Second)
		return nil
	case err := <-errc:
		return err
	}
}

// Shutdown ends every session with <system-shutdown/> and waits up to
// timeout. Sessions waiting to be resumed end too, so the messages queued for
// them are kept offline.
func (s *Server) Shutdown(timeout time.Duration) {
	s.mu.Lock()
	s.closing = true
	sessions := make([]*session, 0, len(s.all))
	for ss := range s.all {
		sessions = append(sessions, ss)
	}
	s.mu.Unlock()
	for _, ss := range sessions {
		ss.Kick("system-shutdown")
	}
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(timeout):
		s.Log.Warn("shutdown timed out with sessions still open")
	}
	s.expireParked()
}

func (s *Server) isClosing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closing
}

func (s *Server) track(ss *session) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false
	}
	s.all[ss] = struct{}{}
	s.wg.Add(1)
	return true
}

// forget drops a session whose reader has finished. The connection's
// goroutine still calls wg.Done.
func (s *Server) forget(ss *session) {
	s.mu.Lock()
	delete(s.all, ss)
	s.mu.Unlock()
}

// retrack records that a connection now serves a resumed session.
func (s *Server) retrack(from, to *session) {
	s.mu.Lock()
	delete(s.all, from)
	s.all[to] = struct{}{}
	s.mu.Unlock()
}
