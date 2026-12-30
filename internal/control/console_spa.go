package control

import (
	"io/fs"
	"net/http"
	"strings"

	"github.com/ashwnn/crowdsec-cloud/web"
)

func (a *api) consoleSPA(mux *http.ServeMux) {
	assets := web.Assets()
	if assets != nil && serveConsoleSPA(mux, assets) {
		return
	}
	mux.HandleFunc("GET /console/", func(w http.ResponseWriter, _ *http.Request) {
		consoleHeaders(w)
		http.Error(w, "Console assets are missing. Build the frontend before building the binary.", http.StatusServiceUnavailable)
	})
}

func serveConsoleSPA(mux *http.ServeMux, assets fs.FS) bool {
	index, err := fs.ReadFile(assets, "index.html")
	if err != nil {
		return false
	}
	files := http.StripPrefix("/console/", http.FileServerFS(assets))
	mux.HandleFunc("GET /console/assets/", func(w http.ResponseWriter, r *http.Request) {
		consoleHeaders(w)
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		files.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /console/", func(w http.ResponseWriter, r *http.Request) {
		consoleHeaders(w)
		if strings.HasPrefix(r.URL.Path, "/console/.") {
			http.NotFound(w, r)
			return
		}
		headers := w.Header()
		headers.Set("Content-Security-Policy", headers.Get("Content-Security-Policy")+"; font-src 'self'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(index)
	})
	return true
}
