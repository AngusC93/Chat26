// Package ui embeds the built web chat client (web/projects/chat). `make ui`
// builds it into dist/app; without that, dist holds only a placeholder and
// /chat/ explains how to build it.
package ui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var files embed.FS

// FS returns the built client, or nil if it has not been built.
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
