package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var embedded embed.FS

// Assets returns the compiled console, or nil when a source-only build omitted it.
func Assets() fs.FS {
	if _, err := embedded.Open("dist/index.html"); err != nil {
		return nil
	}
	files, _ := fs.Sub(embedded, "dist")
	return files
}
