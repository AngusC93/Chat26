package admin

import (
	"bufio"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestOpenAPIMatchesRoutes keeps api/openapi.yaml and the router in step:
// every documented operation is served, every served route is documented,
// and each documents the role the router enforces.
func TestOpenAPIMatchesRoutes(t *testing.T) {
	documented := documentedRoles(t)
	served := map[string]string{}
	for _, r := range (&Server{}).routes() {
		served[r.method+" "+r.path] = r.min.String()
	}
	var ops []string
	for op := range documented {
		ops = append(ops, op)
	}
	for op := range served {
		if _, ok := documented[op]; !ok {
			ops = append(ops, op)
		}
	}
	slices.Sort(ops)
	for _, op := range ops {
		d, inSpec := documented[op]
		s, inRouter := served[op]
		switch {
		case !inSpec:
			t.Errorf("%s is served but not in api/openapi.yaml", op)
		case !inRouter:
			t.Errorf("%s is in api/openapi.yaml but not served", op)
		case d != s:
			t.Errorf("%s: spec says role %q, router enforces %q", op, d, s)
		}
	}
}

// documentedRoles reads api/openapi.yaml: "GET /path" -> the role its
// description names ("Role: operator.").
func documentedRoles(t *testing.T) map[string]string {
	t.Helper()
	f, err := os.Open("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	pathRe := regexp.MustCompile(`^  (/\S+):$`)
	methodRe := regexp.MustCompile(`^    (get|put|post|patch|delete):$`)
	roleRe := regexp.MustCompile(`Role: (viewer|operator|admin)\.`)
	documented := map[string]string{} // "GET /path" -> role
	var path, op string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "components:") {
			break
		}
		if m := pathRe.FindStringSubmatch(line); m != nil {
			path = m[1]
		} else if m := methodRe.FindStringSubmatch(line); m != nil && path != "" {
			op = strings.ToUpper(m[1]) + " " + path
			documented[op] = ""
		} else if m := roleRe.FindStringSubmatch(line); m != nil && op != "" && documented[op] == "" {
			documented[op] = m[1]
		}
	}
	return documented
}
