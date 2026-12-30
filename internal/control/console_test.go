package control

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestConsole(t *testing.T) {
	s := newTestStore(t)
	if w := request(t, newTestHandler(t, s, Config{}), http.MethodGet, "/console/", "", nil); w.Code != http.StatusNotFound {
		t.Fatalf("disabled console: %d", w.Code)
	}
	h := newTestHandler(t, s, Config{ConsolePassword: "test-console-passphrase"})
	watcher := testAgent(t, s, h, "edge-01")
	if w := request(t, h, http.MethodGet, "/console/", watcher, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("console accepted watcher credentials: %d", w.Code)
	}
	if w := request(t, h, http.MethodPost, "/v3/metrics/", watcher, map[string]any{}); w.Code != http.StatusOK {
		t.Fatalf("metrics: %d", w.Code)
	}
	now := time.Now().Unix()
	mustExec(t, s, "INSERT INTO signals VALUES ('edge-01', 'one', '192.0.2.7', '<script>', ?)", now)
	mustExec(t, s, "INSERT INTO feed_entries VALUES ('tor-exits', '192.0.2.7', ?)", now+60)
	r := httptest.NewRequest(http.MethodGet, "/console/", nil)
	r.SetBasicAuth("admin", "test-console-passphrase")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("console: %d", w.Code)
	}
	for _, expected := range []string{"Reporting", "edge-01", "192.0.2.7", "&lt;script&gt;", "Tor exit"} {
		if !strings.Contains(w.Body.String(), expected) {
			t.Errorf("console missing %q", expected)
		}
	}
}
