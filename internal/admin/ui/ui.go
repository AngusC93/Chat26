// Package ui embeds the built admin UI (web/projects/admin). `make ui`
// builds it into dist/app; without that, dist holds only a placeholder and
// the admin server explains how to build the UI.
package ui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var files embed.FS

// FS returns the built UI, or nil if it has not been built.
func FS() fs.FS {
	sub, err := fs.Sub(files, "dist/app")
	if err != nil {
		return nil
	}
	if _, err := fs.Stat(sub, "index.html"); err != nil {
		return nil
	}
	return sub
}
