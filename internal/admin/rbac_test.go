package admin

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// TestRoleMatrix calls every API route as no one, a viewer, an operator and
// an admin, expecting the role api/openapi.yaml documents for it (not the
// router's own table, so a route whose role is lowered by mistake fails
// here as well as in TestOpenAPIMatchesRoutes). Below that role the answer must be 401 (signed out) or 403;
// at or above it, the guard must let the request through: whatever the
// handler makes of placeholder parameters and an empty body, it must not be
// 401, 403 or a server error. Lower roles go first, so nothing a permitted
// call changes can hide a refusal.
func TestRoleMatrix(t *testing.T) {
	h := newHarness(t)
	clients := []struct {
		role Role
		name string
		c    *http.Client
	}{
		{-1, "signed out", &http.Client{Transport: h.ts.Client().Transport}},
		{RoleViewer, "viewer", h.browser(map[string]any{"sub": "rbac-v", "groups": []string{"staff"}})},
		{RoleOperator, "operator", h.browser(map[string]any{"sub": "rbac-o", "groups": []string{"ops"}})},
		{RoleAdmin, "admin", h.browser(map[string]any{"sub": "rbac-a", "groups": []string{"admins"}})},
	}
	placeholder := strings.NewReplacer("{jid}", "nobody@example.com", "{id}", "999999", "{nick}", "nobody")

	docs := documentedRoles(t)
	routes := h.srv.routes()
	slices.SortFunc(routes, func(a, b route) int { return strings.Compare(a.method+a.path, b.method+b.path) })
	for _, rt := range routes {
		path := placeholder.Replace(rt.path)
		want, ok := docs[rt.method+" "+rt.path]
		if !ok {
			continue // TestOpenAPIMatchesRoutes reports it
		}
		min := parseRole(want)
		for _, cl := range clients {
			req, _ := http.NewRequest(rt.method, h.ts.URL+path, strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(csrfHeader, csrfValue)
			resp, err := cl.c.Do(req)
			if err != nil {
				t.Fatalf("%s %s as %s: %v", rt.method, rt.path, cl.name, err)
			}
			// Event streams never end: the status is all that matters.
			if resp.Header.Get("Content-Type") != "text/event-stream" {
				io.Copy(io.Discard, resp.Body)
			}
			resp.Body.Close()
			got := resp.StatusCode
			switch {
			case cl.role < 0 && got != http.StatusUnauthorized:
				t.Errorf("%s %s signed out: %d, want 401", rt.method, rt.path, got)
			case cl.role >= 0 && cl.role < min && got != http.StatusForbidden:
				t.Errorf("%s %s as %s (needs %s): %d, want 403", rt.method, rt.path, cl.name, min, got)
			case cl.role >= min && (got == http.StatusUnauthorized || got == http.StatusForbidden || got >= 500):
				t.Errorf("%s %s as %s (needs %s): %d", rt.method, rt.path, cl.name, min, got)
			}
		}
	}
}
