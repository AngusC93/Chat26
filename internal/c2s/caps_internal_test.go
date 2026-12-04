package c2s

import (
	"testing"

	"xmppd/internal/xmlstream"
)

// The worked examples of XEP-0115 §5.2 and §5.3.
func TestCapsVer(t *testing.T) {
	simple := `<query xmlns='http://jabber.org/protocol/disco#info' node='http://code.google.com/p/exodus#QgayPKawpkPSDYmwT/WM94uAlu0='>
	  <identity category='client' name='Exodus 0.9.1' type='pc'/>
	  <feature var='http://jabber.org/protocol/caps'/>
	  <feature var='http://jabber.org/protocol/disco#info'/>
	  <feature var='http://jabber.org/protocol/disco#items'/>
	  <feature var='http://jabber.org/protocol/muc'/>
	</query>`
	complex := `<query xmlns='http://jabber.org/protocol/disco#info' node='http://psi-im.org#q07IKJEyjvHSyhy//CH0CxmKi8w='>
	  <identity xml:lang='en' category='client' name='Psi 0.11' type='pc'/>
	  <identity xml:lang='el' category='client' name='Ψ 0.11' type='pc'/>
	  <feature var='http://jabber.org/protocol/caps'/>
	  <feature var='http://jabber.org/protocol/disco#info'/>
	  <feature var='http://jabber.org/protocol/disco#items'/>
	  <feature var='http://jabber.org/protocol/muc'/>
	  <x xmlns='jabber:x:data' type='result'>
	    <field var='FORM_TYPE' type='hidden'><value>urn:xmpp:dataforms:softwareinfo</value></field>
	    <field var='ip_version'><value>ipv4</value><value>ipv6</value></field>
	    <field var='os'><value>Mac</value></field>
	    <field var='os_version'><value>10.5.1</value></field>
	    <field var='software'><value>Psi</value></field>
	    <field var='software_version'><value>0.11</value></field>
	  </x>
	</query>`
	for want, doc := range map[string]string{"QgayPKawpkPSDYmwT/WM94uAlu0=": simple, "q07IKJEyjvHSyhy//CH0CxmKi8w=": complex} {
		q, err := xmlstream.ParseElement([]byte(doc), "jabber:client", nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := capsVer(q); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}
