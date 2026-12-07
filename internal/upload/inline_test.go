package upload

import "testing"

func TestInline(t *testing.T) {
	for ct, want := range map[string]bool{
		"image/png": true, "image/jpeg": true, "video/mp4": true, "audio/ogg; codecs=opus": true,
		"image/svg+xml": false, "text/html": false, "application/pdf": false, "": false,
	} {
		if inline(ct) != want {
			t.Errorf("inline(%q) = %v", ct, !want)
		}
	}
}
