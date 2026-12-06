package admin

import (
	"net/http"
	"sync"
	"time"
)

// Reads of data that is not releasable to everyone with console access are
// audited (ISM-1910, 2015): the audit log itself, the configuration and its
// past versions, and spam reports (which quote messages). Repeats by the
// same person within readAuditEvery are recorded once, so timed refreshes
// do not flood the log.
var readAudited = map[string]string{
	"GET /api/v1/audit":                "audit.read",
	"GET /api/v1/config":               "config.read",
	"GET /api/v1/config/versions/{id}": "config.version_read",
	"GET /api/v1/reports":              "reports.read",
}

const readAuditEvery = 5 * time.Minute

type readSeen struct {
	mu sync.Mutex
	m  map[string]time.Time
}

// auditRead records a successful read of an audited route by p.
func (s *Server) auditRead(r *http.Request, p *Principal) {
	action, ok := readAudited[r.Pattern]
	if !ok || s.audit == nil {
		return
	}
	target := r.PathValue("id")
	key := p.Subject + "\x00" + action + "\x00" + target + "\x00" + r.URL.RawQuery
	now := time.Now()
	s.reads.mu.Lock()
	if s.reads.m == nil {
		s.reads.m = map[string]time.Time{}
	}
	for k, t := range s.reads.m {
		if now.Sub(t) > readAuditEvery {
			delete(s.reads.m, k)
		}
	}
	_, recent := s.reads.m[key]
	if !recent {
		s.reads.m[key] = now
	}
	s.reads.mu.Unlock()
	if recent {
		return
	}
	var details map[string]any
	if q := r.URL.RawQuery; q != "" {
		details = map[string]any{"query": q}
	}
	if err := s.audit.Record(r.Context(), p.actor(), action, target, details); err != nil {
		s.log.Error("auditing a read", "action", action, "err", err)
	}
}
