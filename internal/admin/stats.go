package admin

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime/metrics"
	"strings"
	"sync"
	"time"
	"xmppd/internal/upload"

	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/certs"
	"xmppd/internal/config"
	"xmppd/internal/obs"
	"xmppd/internal/relay"
	"xmppd/internal/s2s"
)

// Sources are the hot-path instruments the collector reads. It only loads
// atomics, so collecting never slows routing.
type Sources struct {
	Ingress, Egress *obs.Histogram
	Sessions        *obs.Gauge
	Logins          *obs.Counter
	AuthFailures    *obs.Counter
	Dropped         *obs.Counter
	// Resumed counts stream management resumptions; optional.
	Resumed *obs.Counter
	// PushSent counts push notifications; optional.
	PushSent *obs.Counter
	// Relay is the web client's relay to other servers; optional.
	Relay *relay.Metrics
	// Federation is optional (nil when server-to-server is not running).
	Federation *s2s.Metrics
	// Transfer and Upload are optional.
	Transfer *upload.Filter
	Upload   *upload.Service
}

// Latency is a latency distribution in microseconds.
type Latency struct {
	Count uint64  `json:"count"`
	Mean  float64 `json:"mean_us"`
	P50   float64 `json:"p50_us"`
	P99   float64 `json:"p99_us"`
	P999  float64 `json:"p999_us"`
	Max   float64 `json:"max_us"`
}

func toLatency(s obs.Summary) Latency {
	us := func(d time.Duration) float64 { return float64(d.Nanoseconds()) / 1e3 }
	return Latency{Count: s.Count, Mean: us(s.Mean), P50: us(s.P50), P99: us(s.P99), P999: us(s.P999), Max: us(s.Max)}
}

// Sample is one second of server activity.
type Sample struct {
	T                  int64   `json:"t"` // unix milliseconds at the end of the second
	Sessions           int64   `json:"sessions"`
	StanzasPerSec      float64 `json:"stanzas_per_sec"`
	LoginsPerSec       float64 `json:"logins_per_sec"`
	AuthFailuresPerSec float64 `json:"auth_failures_per_sec"`
	DroppedPerSec      float64 `json:"dropped_per_sec"`
	// Ingress: from a stanza being read to it being queued for its recipients.
	Ingress Latency `json:"ingress"`
	// Egress: from a stanza being queued to it being written to the socket.
	Egress       Latency `json:"egress"`
	Goroutines   uint64  `json:"goroutines"`
	HeapBytes    uint64  `json:"heap_bytes"`
	GCPerSec     float64 `json:"gc_per_sec"`
	GCPauseMaxUs float64 `json:"gc_pause_max_us"`
	// S2SLinks counts established server-to-server connections (both directions).
	S2SLinks      int64 `json:"s2s_links"`
	DBConns       int32 `json:"db_conns"`
	DBConnsInUse  int32 `json:"db_conns_in_use"`
	ConfigVersion int64 `json:"config_version"`
}

// Check is the result of one health check.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok | warn | fail
	Detail string `json:"detail"`
}

// Health is the server's overall health.
type Health struct {
	Status    string    `json:"status"` // ok | warn | fail (worst check)
	CheckedAt time.Time `json:"checked_at"`
	Checks    []Check   `json:"checks"`
}

// HealthCheck is a named probe. It is called every healthInterval with a
// timeout and must be safe to call concurrently with request handling.
type HealthCheck struct {
	Name string
	Run  func(ctx context.Context) (status, detail string)
}

const (
	historyLen     = 300 // seconds of history kept for the dashboard
	healthInterval = 15 * time.Second
)

// Collector samples Sources once a second and streams the samples.
type Collector struct {
	src     Sources
	cfg     *config.Holder
	pool    *pgxpool.Pool
	checks  []HealthCheck
	started time.Time

	mu      sync.Mutex
	history []Sample
	health  Health
	subs    map[chan event]struct{}
}

type event struct {
	name string
	data []byte
}

// NewCollector creates a collector; call Run to start sampling.
func NewCollector(src Sources, cfg *config.Holder, pool *pgxpool.Pool, checks []HealthCheck) *Collector {
	return &Collector{src: src, cfg: cfg, pool: pool, checks: checks, started: time.Now(),
		health: Health{Status: "ok", Checks: []Check{}}, subs: map[chan event]struct{}{}}
}

// Run samples until ctx ends.
func (c *Collector) Run(ctx context.Context) {
	go c.runHealth(ctx)
	var prevIn, prevEg, curIn, curEg, win obs.Counts
	c.src.Ingress.Counts(&prevIn)
	c.src.Egress.Counts(&prevEg)
	prev := c.counters()
	gc := newGCReader()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			secs := now.Sub(last).Seconds()
			last = now
			c.src.Ingress.Counts(&curIn)
			c.src.Egress.Counts(&curEg)
			cur := c.counters()
			s := Sample{T: now.UnixMilli(), Sessions: c.src.Sessions.Value(), ConfigVersion: c.cfg.Load().Version}
			win.Sub(&curIn, &prevIn)
			s.Ingress = toLatency(win.Summary())
			win.Sub(&curEg, &prevEg)
			s.Egress = toLatency(win.Summary())
			s.StanzasPerSec = float64(s.Ingress.Count) / secs
			s.LoginsPerSec = float64(cur[0]-prev[0]) / secs
			s.AuthFailuresPerSec = float64(cur[1]-prev[1]) / secs
			s.DroppedPerSec = float64(cur[2]-prev[2]) / secs
			s.Goroutines, s.HeapBytes, s.GCPerSec, s.GCPauseMaxUs = gc.read(secs)
			if f := c.src.Federation; f != nil {
				s.S2SLinks = f.LinksIn.Value() + f.LinksOut.Value()
			}
			if c.pool != nil {
				st := c.pool.Stat()
				s.DBConns, s.DBConnsInUse = st.TotalConns(), st.AcquiredConns()
			}
			prevIn, curIn = curIn, prevIn
			prevEg, curEg = curEg, prevEg
			prev = cur
			c.publish(s)
		}
	}
}

func (c *Collector) counters() [3]uint64 {
	return [3]uint64{c.src.Logins.Value(), c.src.AuthFailures.Value(), c.src.Dropped.Value()}
}

func (c *Collector) publish(s Sample) {
	data, _ := json.Marshal(s)
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.history) == historyLen {
		copy(c.history, c.history[1:])
		c.history = c.history[:historyLen-1]
	}
	c.history = append(c.history, s)
	c.broadcast(event{"sample", data})
}

// broadcast sends to every subscriber without blocking; a subscriber that
// has fallen 16 events behind misses events. c.mu must be held.
func (c *Collector) broadcast(e event) {
	for ch := range c.subs {
		select {
		case ch <- e:
		default:
		}
	}
}

func (c *Collector) runHealth(ctx context.Context) {
	for {
		h := Health{Status: "ok", CheckedAt: time.Now(), Checks: []Check{}}
		results := make([]Check, len(c.checks))
		var wg sync.WaitGroup
		for i, chk := range c.checks {
			wg.Add(1)
			go func() {
				defer wg.Done()
				cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				st, detail := chk.Run(cctx)
				results[i] = Check{Name: chk.Name, Status: st, Detail: detail}
			}()
		}
		wg.Wait()
		rank := map[string]int{"ok": 0, "warn": 1, "fail": 2}
		for _, r := range results {
			h.Checks = append(h.Checks, r)
			if rank[r.Status] > rank[h.Status] {
				h.Status = r.Status
			}
		}
		data, _ := json.Marshal(h)
		c.mu.Lock()
		c.health = h
		c.broadcast(event{"health", data})
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(healthInterval):
		}
	}
}

// Health returns the latest health result.
func (c *Collector) Health() Health {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.health
}

// History returns up to historyLen recent samples, oldest first.
func (c *Collector) History() []Sample {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Sample{}, c.history...)
}

func (c *Collector) subscribe() (chan event, []Sample, Health) {
	ch := make(chan event, 16)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.subs[ch] = struct{}{}
	return ch, append([]Sample{}, c.history...), c.health
}

func (c *Collector) unsubscribe(ch chan event) {
	c.mu.Lock()
	delete(c.subs, ch)
	c.mu.Unlock()
}

// gcReader reads runtime metrics, keeping the previous GC pause histogram so
// it can report the longest pause in each window.
type gcReader struct {
	samples    []metrics.Sample
	prevCycles uint64
	prevPauses []uint64
}

func newGCReader() *gcReader {
	g := &gcReader{samples: []metrics.Sample{
		{Name: "/sched/goroutines:goroutines"},
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/gc/cycles/total:gc-cycles"},
		{Name: "/sched/pauses/total/gc:seconds"},
	}}
	g.read(1)
	return g
}

func (g *gcReader) read(secs float64) (goroutines, heap uint64, gcPerSec, pauseMaxUs float64) {
	metrics.Read(g.samples)
	if v := g.samples[0].Value; v.Kind() == metrics.KindUint64 {
		goroutines = v.Uint64()
	}
	if v := g.samples[1].Value; v.Kind() == metrics.KindUint64 {
		heap = v.Uint64()
	}
	if v := g.samples[2].Value; v.Kind() == metrics.KindUint64 {
		gcPerSec = float64(v.Uint64()-g.prevCycles) / secs
		g.prevCycles = v.Uint64()
	}
	if v := g.samples[3].Value; v.Kind() == metrics.KindFloat64Histogram {
		h := v.Float64Histogram()
		if len(g.prevPauses) == len(h.Counts) {
			for i := len(h.Counts) - 1; i >= 0; i-- {
				if h.Counts[i] > g.prevPauses[i] {
					pauseMaxUs = h.Buckets[i] * 1e6 // lower bound of the highest bucket hit
					if up := h.Buckets[i+1]; up < 1e9 {
						pauseMaxUs = up * 1e6
					}
					break
				}
			}
		}
		g.prevPauses = append(g.prevPauses[:0], h.Counts...)
	}
	return
}

// --- health checks ---

// DefaultChecks returns the standard health checks.
func DefaultChecks(pool *pgxpool.Pool, ldap interface{ Test(context.Context) error }, cs *certs.Store, cfg *config.Holder) []HealthCheck {
	var checks []HealthCheck
	if pool != nil {
		checks = append(checks, HealthCheck{"database", func(ctx context.Context) (string, string) {
			start := time.Now()
			if err := pool.Ping(ctx); err != nil {
				return "fail", err.Error()
			}
			return "ok", fmt.Sprintf("responded in %s", time.Since(start).Round(100*time.Microsecond))
		}})
	}
	if ldap != nil {
		checks = append(checks, HealthCheck{"ldap", func(ctx context.Context) (string, string) {
			if len(cfg.Load().LDAP.URLs) == 0 {
				return "fail", "no directory configured: nobody can sign in"
			}
			start := time.Now()
			if err := ldap.Test(ctx); err != nil {
				return "fail", err.Error()
			}
			return "ok", fmt.Sprintf("service bind in %s", time.Since(start).Round(100*time.Microsecond))
		}})
	}
	if cs != nil {
		checks = append(checks, HealthCheck{"certificates", func(context.Context) (string, string) {
			infos := cs.Info()
			if len(infos) == 0 {
				return "fail", "no certificates loaded"
			}
			soonest := infos[0]
			for _, i := range infos[1:] {
				if i.NotAfter.Before(soonest.NotAfter) {
					soonest = i
				}
			}
			left := time.Until(soonest.NotAfter)
			msg := fmt.Sprintf("%s expires in %d days", strings.Join(soonest.Names, ", "), int(left.Hours()/24))
			switch {
			case left <= 0:
				return "fail", strings.Join(soonest.Names, ", ") + " has expired"
			case left < 14*24*time.Hour:
				return "warn", msg
			}
			return "ok", msg
		}})
	}
	checks = append(checks, HealthCheck{"configuration", func(context.Context) (string, string) {
		s := cfg.Load()
		if len(s.PendingRestart) > 0 {
			return "warn", fmt.Sprintf("version %d is active; restart to apply %s", s.Version, strings.Join(s.PendingRestart, ", "))
		}
		return "ok", fmt.Sprintf("version %d is active", s.Version)
	}})
	return checks
}

// --- handlers ---

func (s *Server) getStats(w http.ResponseWriter, r *http.Request, p *Principal) error {
	src := s.Stats.src
	writeJSON(w, http.StatusOK, map[string]any{
		"started_at": s.Stats.started,
		"history":    s.Stats.History(),
		"lifetime": map[string]any{
			"ingress":       toLatency(src.Ingress.Snapshot()),
			"egress":        toLatency(src.Egress.Snapshot()),
			"logins":        src.Logins.Value(),
			"auth_failures": src.AuthFailures.Value(),
			"dropped":       src.Dropped.Value(),
		},
	})
	return nil
}

func (s *Server) getHealth(w http.ResponseWriter, r *http.Request, p *Principal) error {
	writeJSON(w, http.StatusOK, s.Stats.Health())
	return nil
}

// streamStats is a Server-Sent Events feed: a "history" event with recent
// samples, then a "sample" event every second and a "health" event every
// 15 seconds. It ends with "expired" when the session does.
func (s *Server) streamStats(w http.ResponseWriter, r *http.Request, p *Principal) error {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	ch, history, health := s.Stats.subscribe()
	defer s.Stats.unsubscribe(ch)
	send := func(name string, data []byte) error {
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, data); err != nil {
			return err
		}
		return rc.Flush()
	}
	hist, _ := json.Marshal(history)
	hl, _ := json.Marshal(health)
	if _, err := fmt.Fprint(w, "retry: 3000\n\n"); err != nil {
		return nil
	}
	if send("history", hist) != nil || send("health", hl) != nil {
		return nil
	}
	recheck := time.NewTicker(time.Minute)
	defer recheck.Stop()
	for {
		select {
		case <-r.Context().Done():
			return nil
		case <-recheck.C:
			if !s.stillValid(r.Context(), p) {
				_ = send("expired", []byte("{}"))
				return nil
			}
		case e := <-ch:
			if send(e.name, e.data) != nil {
				return nil
			}
		}
	}
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if s.Pool != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := s.Pool.Ping(ctx); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	w.Write([]byte("ok\n"))
}

// handleMetrics writes Prometheus text exposition. metricsGuard protects it:
// it holds no personal data but does describe the deployment (ASVS A5).
func (s *Server) metricsGuard(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && s.metricsToken != "" &&
			subtle.ConstantTimeCompare([]byte(tok), []byte(s.metricsToken)) == 1 {
			h.ServeHTTP(w, r)
			return
		}
		p, err := s.authenticate(r)
		if err != nil {
			writeProblem(w, err)
			return
		}
		if p.Role < RoleViewer {
			writeProblem(w, errForbidden("this needs the viewer role"))
			return
		}
		h.ServeHTTP(w, r)
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	src := s.Stats.src
	var b strings.Builder
	metric := func(name, typ, help string, lines ...string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
		for _, l := range lines {
			b.WriteString(l)
			b.WriteByte('\n')
		}
	}
	summary := func(name, help string, sum obs.Summary) {
		metric(name, "summary", help,
			fmt.Sprintf(`%s{quantile="0.5"} %g`, name, sum.P50.Seconds()),
			fmt.Sprintf(`%s{quantile="0.99"} %g`, name, sum.P99.Seconds()),
			fmt.Sprintf(`%s{quantile="0.999"} %g`, name, sum.P999.Seconds()),
			fmt.Sprintf(`%s_sum %g`, name, sum.Sum.Seconds()),
			fmt.Sprintf(`%s_count %d`, name, sum.Count))
	}
	metric("xmppd_c2s_sessions", "gauge", "Bound client sessions.", fmt.Sprintf("xmppd_c2s_sessions %d", src.Sessions.Value()))
	metric("xmppd_logins_total", "counter", "Successful client logins.", fmt.Sprintf("xmppd_logins_total %d", src.Logins.Value()))
	metric("xmppd_auth_failures_total", "counter", "Failed client logins.", fmt.Sprintf("xmppd_auth_failures_total %d", src.AuthFailures.Value()))
	if src.Resumed != nil {
		metric("xmppd_c2s_resumptions_total", "counter", "Dropped client sessions resumed with stream management (XEP-0198).",
			fmt.Sprintf("xmppd_c2s_resumptions_total %d", src.Resumed.Value()))
	}
	if src.PushSent != nil {
		metric("xmppd_push_notifications_total", "counter", "Push notifications sent to app servers (XEP-0357).",
			fmt.Sprintf("xmppd_push_notifications_total %d", src.PushSent.Value()))
	}
	if r := src.Relay; r != nil {
		metric("xmppd_relay_connections", "gauge", "Web client sessions relayed to other servers.",
			fmt.Sprintf("xmppd_relay_connections %d", r.Connections.Value()))
		metric("xmppd_relay_bytes_total", "counter", "Bytes relayed to and from other servers.",
			fmt.Sprintf("xmppd_relay_bytes_total %d", r.Bytes.Value()))
		metric("xmppd_relay_refused_total", "counter", "Relay connections refused (ticket, ban, destination or connect failure).",
			fmt.Sprintf("xmppd_relay_refused_total %d", r.Refused.Value()))
	}
	if s.Licence != nil {
		st := s.Licence.Status()
		days := -1
		if st.DaysLeft != nil {
			days = *st.DaysLeft
		}
		metric("xmppd_licence_days_left", "gauge", "Days until the licence expires; -1 without one or once expired.",
			fmt.Sprintf("xmppd_licence_days_left %d", days))
		metric("xmppd_licence_users", "gauge", "Accounts that have signed in (seats) and the licence's cap.",
			fmt.Sprintf(`xmppd_licence_users{kind="seats"} %d`, st.Seats), fmt.Sprintf(`xmppd_licence_users{kind="cap"} %d`, st.MaxUsers))
		metric("xmppd_licence_state", "gauge", "1 for the licence's current state.",
			fmt.Sprintf(`xmppd_licence_state{state=%q} 1`, st.State))
	}
	metric("xmppd_delivery_dropped_total", "counter", "Stanzas dropped because a recipient's queue was full.",
		fmt.Sprintf("xmppd_delivery_dropped_total %d", src.Dropped.Value()))
	summary("xmppd_ingress_latency_seconds", "From reading a stanza to queuing it for its recipients.", src.Ingress.Snapshot())
	summary("xmppd_egress_latency_seconds", "From queuing a stanza to writing it to the socket.", src.Egress.Snapshot())
	if t := src.Transfer; t != nil {
		metric("xmppd_file_transfer_blocked_total", "counter", "Peer-to-peer file transfer stanzas refused while file transfer is off.",
			fmt.Sprintf(`xmppd_file_transfer_blocked_total{kind="jingle"} %d`, t.Blocked.Jingle.Value()),
			fmt.Sprintf(`xmppd_file_transfer_blocked_total{kind="socks5"} %d`, t.Blocked.SOCKS5.Value()),
			fmt.Sprintf(`xmppd_file_transfer_blocked_total{kind="ibb"} %d`, t.Blocked.IBB.Value()),
			fmt.Sprintf(`xmppd_file_transfer_blocked_total{kind="si"} %d`, t.Blocked.SI.Value()))
	}
	if u := src.Upload; u != nil {
		metric("xmppd_uploads_total", "counter", "Files uploaded (XEP-0363).", fmt.Sprintf("xmppd_uploads_total %d", u.Uploads.Value()))
		metric("xmppd_downloads_total", "counter", "Uploaded files served.", fmt.Sprintf("xmppd_downloads_total %d", u.Downloads.Value()))
	}
	if f := src.Federation; f != nil {
		metric("xmppd_s2s_links", "gauge", "Established server-to-server connections.",
			fmt.Sprintf(`xmppd_s2s_links{direction="in"} %d`, f.LinksIn.Value()),
			fmt.Sprintf(`xmppd_s2s_links{direction="out"} %d`, f.LinksOut.Value()))
		metric("xmppd_s2s_tls_handshake_failures_total", "counter", "Server-to-server TLS failures; reason=version means the peer lacks TLS 1.3.",
			fmt.Sprintf(`xmppd_s2s_tls_handshake_failures_total{reason="version"} %d`, f.TLSFailures.Version.Value()),
			fmt.Sprintf(`xmppd_s2s_tls_handshake_failures_total{reason="certificate"} %d`, f.TLSFailures.Certificate.Value()),
			fmt.Sprintf(`xmppd_s2s_tls_handshake_failures_total{reason="other"} %d`, f.TLSFailures.Other.Value()))
		metric("xmppd_s2s_connect_failures_total", "counter", "Outgoing server connections that could not be established.",
			fmt.Sprintf("xmppd_s2s_connect_failures_total %d", f.ConnectFailures.Value()))
		metric("xmppd_s2s_dialback_total", "counter", "Dialback verifications of connecting servers.",
			fmt.Sprintf(`xmppd_s2s_dialback_total{result="valid"} %d`, f.DialbackVerified.Value()),
			fmt.Sprintf(`xmppd_s2s_dialback_total{result="failed"} %d`, f.DialbackFailures.Value()))
		summary("xmppd_s2s_ingress_latency_seconds", "From reading a stanza from another server to queuing it.", f.Ingress.Snapshot())
		summary("xmppd_s2s_egress_latency_seconds", "From queuing a stanza for another server to writing it.", f.Egress.Snapshot())
	}
	metric("xmppd_config_version", "gauge", "Active runtime configuration version.",
		fmt.Sprintf("xmppd_config_version %d", s.Config.Load().Version))
	if s.Certs != nil {
		var lines []string
		for _, c := range s.Certs.Info() {
			lines = append(lines, fmt.Sprintf(`xmppd_cert_expiry_seconds{name=%q} %d`, strings.Join(c.Names, ","), int64(time.Until(c.NotAfter).Seconds())))
		}
		metric("xmppd_cert_expiry_seconds", "gauge", "Seconds until each certificate expires.", lines...)
	}
	w.Write([]byte(b.String()))
}
