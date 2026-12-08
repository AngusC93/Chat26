package c2s_test

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"xmppd/internal/c2s"
	"xmppd/internal/config"
)

func TestExternalServices(t *testing.T) {
	e := newEnv(t)
	sealer, _ := config.NewSealer([]byte("0123456789abcdef0123456789abcdef"))
	e.srv.Sealer = sealer
	alice := e.connect(t, e.opts("alice", "alice-pw", "pc"))

	// Nothing configured: not advertised.
	info, _ := alice.IQ("get", "example.com", "i0", "<query xmlns='http://jabber.org/protocol/disco#info'/>")
	if strings.Contains(info.String(), "urn:xmpp:extdisco:2") {
		t.Fatal("advertised with no services")
	}
	setConfig(t, e, func(r *config.Runtime) {
		r.External.Services = []config.ExternalService{
			{Type: "stun", Host: "stun.example.com"},
			{Type: "turn", Host: "turn.example.com", Transport: "udp", Secret: config.Secret{Plain: "turn-secret"}},
		}
		if err := r.ResolveSecrets(nil, sealer); err != nil {
			t.Fatal(err)
		}
	})
	info, _ = alice.IQ("get", "example.com", "i1", "<query xmlns='http://jabber.org/protocol/disco#info'/>")
	if !strings.Contains(info.String(), "urn:xmpp:extdisco:2") {
		t.Fatalf("not advertised: %s", info)
	}

	r, _ := alice.IQ("get", "example.com", "s", "<services xmlns='urn:xmpp:extdisco:2'/>")
	svcs := r.Child("urn:xmpp:extdisco:2", "services")
	if svcs == nil || len(svcs.Elements()) != 3 { // stun over udp and tcp, turn over udp
		t.Fatalf("services: %s", r)
	}
	var turn = svcs.Elements()[2]
	if turn.Attr("type") != "turn" || turn.Attr("port") != "3478" || turn.Attr("restricted") != "1" {
		t.Fatalf("turn: %s", r)
	}
	// The credentials are the ones the TURN server will derive from its secret.
	exp, _ := strconv.ParseInt(strings.SplitN(turn.Attr("username"), ":", 2)[0], 10, 64)
	user, pass := c2s.TURNCredentials("turn-secret", "alice@example.com", time.Unix(exp, 0))
	if turn.Attr("username") != user || turn.Attr("password") != pass || !strings.HasSuffix(user, ":alice@example.com") {
		t.Fatalf("credentials: %s", turn)
	}
	if d := time.Until(time.Unix(exp, 0)); d < 59*time.Minute || d > time.Hour+time.Minute {
		t.Fatalf("expiry %v", d)
	}
	if svcs.Elements()[0].Attr("username") != "" {
		t.Fatal("credentials on STUN")
	}

	// Filtered by type, and credentials for one service.
	r, _ = alice.IQ("get", "example.com", "t", "<services xmlns='urn:xmpp:extdisco:2' type='turn'/>")
	if n := len(r.Child("urn:xmpp:extdisco:2", "services").Elements()); n != 1 {
		t.Fatalf("filtered: %s", r)
	}
	r, _ = alice.IQ("get", "example.com", "c", "<credentials xmlns='urn:xmpp:extdisco:2'><service host='turn.example.com' type='turn'/></credentials>")
	if c := r.Child("urn:xmpp:extdisco:2", "credentials"); c == nil || c.Elements()[0].Attr("password") == "" {
		t.Fatalf("credentials: %s", r)
	}
	r, _ = alice.IQ("get", "example.com", "c2", "<credentials xmlns='urn:xmpp:extdisco:2'><service host='other.example.com' type='turn'/></credentials>")
	if r.Attr("type") != "error" || !strings.Contains(r.String(), "item-not-found") {
		t.Fatalf("unknown service: %s", r)
	}
}
