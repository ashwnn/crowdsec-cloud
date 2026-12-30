package control

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestServeConsoleSPA(t *testing.T) {
	mux := http.NewServeMux()
	if !serveConsoleSPA(mux, fstest.MapFS{
		"index.html":         {Data: []byte("<main>Console</main>")},
		"assets/app.js":      {Data: []byte("export {};")},
		"assets/inter.woff2": {Data: []byte("font fixture")},
	}) {
		t.Fatal("console SPA was not registered")
	}
	for _, test := range []struct {
		path, body, cache string
		status            int
	}{
		{"/console/", "<main>Console</main>", "no-store", 200},
		{"/console/settings", "<main>Console</main>", "no-store", 200},
		{"/console/assets/app.js", "export {};", "public, max-age=31536000, immutable", 200},
		{"/console/assets/inter.woff2", "font fixture", "public, max-age=31536000, immutable", 200},
		{"/console/assets/missing.js", "404 page not found", "", 404},
	} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, test.path, nil))
		if w.Code != test.status || !strings.Contains(w.Body.String(), test.body) {
			t.Errorf("%s: got status %d and body %q", test.path, w.Code, w.Body)
		}
		if test.cache != "" && w.Header().Get("Cache-Control") != test.cache {
			t.Errorf("%s: unexpected cache policy %q", test.path, w.Header().Get("Cache-Control"))
		}
		csp := w.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "connect-src 'self'") || strings.Contains(csp, "unsafe-inline") {
			t.Errorf("%s: unexpected content security policy %q", test.path, csp)
		}
		if strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") &&
			!strings.HasSuffix(csp, "; font-src 'self'") {
			t.Errorf("%s: document must only allow same-origin fonts, got %q", test.path, csp)
		}
	}
}
