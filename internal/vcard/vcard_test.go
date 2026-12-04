package vcard

import (
	"strings"
	"testing"

	"xmppd/internal/xmlstream"
)

var jpeg = append([]byte{0xFF, 0xD8, 0xFF, 0xE0}, []byte("rest of a jpeg")...)

func TestBuild(t *testing.T) {
	mapping := map[string]string{"FN": "cn", "EMAIL": "mail", "TEL": "telephoneNumber", "PHOTO": "jpegPhoto",
		"FAMILY": "sn", "GIVEN": "givenName", "ORGNAME": "o"}
	attrs := map[string][][]byte{
		"cn": {[]byte("Alice Liddell")}, "mail": {[]byte("a@example.com"), []byte("alice@example.org")},
		"telephonenumber": {[]byte("+61 8 5550 0101")}, "jpegphoto": {jpeg}, "sn": {[]byte("Liddell")},
	}
	stored, err := xmlstream.ParseElement([]byte(`<vCard xmlns='vcard-temp'><FN>Fake Name</FN><NICKNAME>ally</NICKNAME><N><GIVEN>X</GIVEN></N><DESC>hi</DESC></vCard>`), "jabber:client", nil)
	if err != nil {
		t.Fatal(err)
	}
	got := Build(stored, mapping, attrs).String()
	for _, want := range []string{
		"<NICKNAME>ally</NICKNAME>", "<DESC>hi</DESC>", "<FN>Alice Liddell</FN>",
		"<N><FAMILY>Liddell</FAMILY></N>", // N belongs to the directory: the user's GIVEN is dropped
		"<USERID>a@example.com</USERID>", "<USERID>alice@example.org</USERID>",
		"<NUMBER>+61 8 5550 0101</NUMBER>", "<TYPE>image/jpeg</TYPE><BINVAL>",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	if strings.Contains(got, "Fake Name") || strings.Contains(got, "<GIVEN>X") || strings.Contains(got, "ORG") {
		t.Errorf("unexpected content: %s", got)
	}
	if cleaned := Clean(stored, mapping).String(); strings.Contains(cleaned, "FN") || !strings.Contains(cleaned, "NICKNAME") {
		t.Errorf("clean: %s", cleaned)
	}
}

func TestPhotoRejectsNonImages(t *testing.T) {
	if Photo([][]byte{[]byte("not an image"), make([]byte, MaxPhoto+1)}) != nil {
		t.Fatal("accepted")
	}
}
